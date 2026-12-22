require "sync"
require "object-store"

module ObjectStore
  # Streaming GCS Resumable Upload implementing `ObjectStore::MultipartUpload`.
  #
  # Initiates a resumable upload session via `POST .../o?uploadType=resumable`,
  # streams fixed-size chunks with `Content-Range: bytes start-end/*`, finalizes
  # with `Content-Range: bytes start-end/total` (or `bytes */total`), and sends
  # `DELETE <session_uri>` on abort or error.
  class GCSResumableUpload
    include MultipartUpload

    DEFAULT_CHUNK_SIZE = 8 * 1024 * 1024 # 8 MiB (multiple of GCS 256 KiB quantum)

    getter store : GCSObjectStore
    getter path : String
    getter chunk_size : Int32
    getter content_type : String
    getter session_uri : String?
    getter bytes_uploaded : Int64 = 0_i64
    getter chunks_uploaded : Int32 = 0
    getter? closed : Bool = false
    getter? aborted : Bool = false

    @if_generation_match : String?
    @buffer : IO::Memory
    @buf_pos : Int32 = 0
    @mutex = Sync::Mutex.new

    def initialize(
      @store : GCSObjectStore,
      @path : String,
      @chunk_size : Int32 = DEFAULT_CHUNK_SIZE,
      @content_type : String = "application/octet-stream",
      @if_generation_match : String? = nil,
    )
      raise ArgumentError.new("chunk_size must be positive, got #{@chunk_size}") if @chunk_size <= 0
      @buffer = IO::Memory.new
    end

    def put_part(data : Bytes) : Nil
      @mutex.synchronize do
        raise IO::Error.new("GCSResumableUpload for #{@path.inspect} is already closed") if @closed
        return if data.empty?

        # Flush any full chunks already buffered
        while buffered_size >= @chunk_size
          flush_intermediate_chunk(@chunk_size)
        end

        offset = 0
        remaining = data.size

        if buffered_size > 0
          rem_buf = buffered_size
          if rem_buf + remaining >= @chunk_size
            need = @chunk_size - rem_buf
            chunk = Bytes.new(@chunk_size)
            @buffer.to_slice[@buf_pos, rem_buf].copy_to(chunk[0, rem_buf])
            data[offset, need].copy_to(chunk[rem_buf, need])
            reset_buffer
            send_intermediate_chunk(chunk)
            offset += need
            remaining -= need
          else
            compact_buffer if @buf_pos >= @chunk_size
            @buffer.write(data[offset, remaining])
            return
          end
        end

        while remaining >= @chunk_size
          # Leave the final full chunk buffered until either more data arrives
          # or `complete` is called, unless strictly more data remains.
          if remaining == @chunk_size
            @buffer.write(data[offset, remaining])
            return
          end
          send_intermediate_chunk(data[offset, @chunk_size])
          offset += @chunk_size
          remaining -= @chunk_size
        end

        if remaining > 0
          @buffer.write(data[offset, remaining])
        end
      end
    rescue ex
      abort_silently
      raise ex
    end

    def complete : Nil
      @mutex.synchronize do
        raise IO::Error.new("GCSResumableUpload for #{@path.inspect} is already closed") if @closed
        begin
          uri = ensure_session_uri
          rem = buffered_size
          if rem > 0
            final_slice = @buffer.to_slice[@buf_pos, rem]
            start_offset = @bytes_uploaded
            total_size = @bytes_uploaded + rem.to_i64
            @store.upload_resumable_chunk(
              uri,
              final_slice,
              start_offset: start_offset,
              total_size: total_size,
              content_type: @content_type,
              final: true,
            )
            @bytes_uploaded = total_size
            @chunks_uploaded += 1
          else
            @store.upload_resumable_chunk(
              uri,
              Bytes.empty,
              start_offset: @bytes_uploaded,
              total_size: @bytes_uploaded,
              content_type: @content_type,
              final: true,
            )
          end
          reset_buffer
          @closed = true
        rescue ex
          abort_locked_silently
          raise ex
        end
      end
    end

    def abort : Nil
      @mutex.synchronize do
        return if @aborted
        @aborted = true
        @closed = true
        reset_buffer
        if uri = @session_uri
          @store.abort_resumable_upload(uri)
        end
      end
    end

    private def ensure_session_uri : String
      @session_uri ||= @store.initiate_resumable_upload(
        @path,
        content_type: @content_type,
        if_generation_match: @if_generation_match,
      )
    end

    private def buffered_size : Int32
      @buffer.size - @buf_pos
    end

    private def reset_buffer : Nil
      @buffer.clear
      @buf_pos = 0
    end

    private def compact_buffer : Nil
      return if @buf_pos == 0
      rem = buffered_size
      if rem <= 0
        reset_buffer
      else
        rest = Bytes.new(rem)
        @buffer.to_slice[@buf_pos, rem].copy_to(rest)
        reset_buffer
        @buffer.write(rest)
      end
    end

    private def flush_intermediate_chunk(len : Int32) : Nil
      slice = @buffer.to_slice[@buf_pos, len]
      copy = Bytes.new(len)
      slice.copy_to(copy)
      @buf_pos += len
      reset_buffer if @buf_pos >= @buffer.size
      send_intermediate_chunk(copy)
    end

    private def send_intermediate_chunk(chunk : Bytes) : Nil
      uri = ensure_session_uri
      @store.upload_resumable_chunk(
        uri,
        chunk,
        start_offset: @bytes_uploaded,
        total_size: nil,
        content_type: @content_type,
        final: false,
      )
      @bytes_uploaded += chunk.size.to_i64
      @chunks_uploaded += 1
    end

    private def abort_silently : Nil
      @mutex.synchronize { abort_locked_silently }
    end

    private def abort_locked_silently : Nil
      return if @aborted
      @aborted = true
      @closed = true
      reset_buffer
      if uri = @session_uri
        @store.abort_resumable_upload(uri) rescue nil
      end
    end
  end

  # Streaming write-only `IO` for `GCSObjectStore#open_write` that uses a
  # single-shot media upload for small payloads and transparently spills to a
  # `GCSResumableUpload` once `single_put_threshold` is reached.
  class GCSWriteIO < IO
    getter bytes_written : Int64 = 0_i64
    getter? closed : Bool = false
    getter? aborted : Bool = false

    @store : GCSObjectStore
    @path : String
    @chunk_size : Int32
    @single_put_threshold : Int64
    @content_type : String
    @buffer : IO::Memory
    @upload : GCSResumableUpload? = nil

    def initialize(
      @store : GCSObjectStore,
      @path : String,
      @chunk_size : Int32 = GCSResumableUpload::DEFAULT_CHUNK_SIZE,
      @single_put_threshold : Int64 = GCSObjectStore::DEFAULT_MULTIPART_THRESHOLD,
      @content_type : String = "application/octet-stream",
    )
      @buffer = IO::Memory.new
    end

    def read(slice : Bytes) : Int32
      raise IO::Error.new("GCSWriteIO is write-only")
    end

    def write(slice : Bytes) : Nil
      check_open
      return if slice.empty?
      @bytes_written += slice.size.to_i64

      if upload = @upload
        upload.put_part(slice)
      elsif (@buffer.size.to_i64 + slice.size.to_i64) < @single_put_threshold
        @buffer.write(slice)
      else
        upload = GCSResumableUpload.new(
          store: @store,
          path: @path,
          chunk_size: @chunk_size,
          content_type: @content_type,
        )
        @upload = upload
        if @buffer.size > 0
          upload.put_part(@buffer.to_slice)
          @buffer.clear
        end
        upload.put_part(slice)
      end
    rescue ex
      abort_silently
      raise ex
    end

    def close : Nil
      return if @closed
      begin
        if upload = @upload
          upload.complete unless upload.closed?
        else
          @store.put_single_object(@path, @buffer.to_slice, content_type: @content_type)
          @buffer.clear
        end
        @closed = true
      rescue ex
        abort_silently
        raise ex
      end
    end

    def abort : Nil
      return if @aborted
      @aborted = true
      @closed = true
      @buffer.clear
      if upload = @upload
        upload.abort unless upload.closed?
      end
    end

    private def abort_silently : Nil
      abort
    rescue
    end
  end
end
