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
    @buffer : Bytes
    @buf_len : Int32 = 0
    @mutex = Sync::Mutex.new

    def initialize(
      @store : GCSObjectStore,
      @path : String,
      @chunk_size : Int32 = DEFAULT_CHUNK_SIZE,
      @content_type : String = "application/octet-stream",
      @if_generation_match : String? = nil,
    )
      raise ArgumentError.new("chunk_size must be positive, got #{@chunk_size}") if @chunk_size <= 0
      @buffer = Bytes.new(@chunk_size)
    end

    def put_part(data : Bytes) : Nil
      @mutex.synchronize do
        raise IO::Error.new("GCSResumableUpload for #{@path.inspect} is already closed") if @closed
        return if data.empty?

        begin
          offset = 0
          remaining = data.size

          # If staging buffer is already full from a previous put_part, flush it now
          # because strictly more data has arrived.
          if @buf_len == @chunk_size
            send_intermediate_chunk(@buffer)
            @buf_len = 0
          end

          if @buf_len > 0
            space = @chunk_size - @buf_len
            take = Math.min(space, remaining)
            data[offset, take].copy_to(@buffer[@buf_len, take])
            @buf_len += take
            offset += take
            remaining -= take

            # Only flush if more data follows; otherwise retain the full staging
            # buffer so `complete` can send it directly as the final PUT.
            if @buf_len == @chunk_size && remaining > 0
              send_intermediate_chunk(@buffer)
              @buf_len = 0
            end
          end

          while remaining > @chunk_size
            send_intermediate_chunk(data[offset, @chunk_size])
            offset += @chunk_size
            remaining -= @chunk_size
          end

          if remaining > 0
            data[offset, remaining].copy_to(@buffer[0, remaining])
            @buf_len = remaining
          end
        rescue ex
          abort_locked_silently
          raise ex
        end
      end
    end

    def complete : Nil
      @mutex.synchronize do
        raise IO::Error.new("GCSResumableUpload for #{@path.inspect} is already closed") if @closed
        begin
          uri = ensure_session_uri
          if @buf_len > 0
            final_slice = @buffer[0, @buf_len]
            start_offset = @bytes_uploaded
            total_size = @bytes_uploaded + @buf_len.to_i64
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
          @buf_len = 0
          @closed = true
        rescue ex
          abort_locked_silently
          raise ex
        end
      end
    end

    def abort : Nil
      @mutex.synchronize do
        return if @aborted || @closed
        @aborted = true
        @closed = true
        @buf_len = 0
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

    private def abort_locked_silently : Nil
      return if @aborted
      @aborted = true
      @closed = true
      @buf_len = 0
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
