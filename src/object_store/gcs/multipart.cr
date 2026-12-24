require "sync"
require "object-store"

module ObjectStore
  # Streaming GCS Resumable Upload implementing `ObjectStore::MultipartUpload`.
  #
  # Lazily initiates a resumable upload session via
  # `POST /upload/storage/v1/b/{bucket}/o?uploadType=resumable`, buffers data
  # into `chunk_size` slices (default 8 MiB, a multiple of GCS's 256 KiB upload
  # quantum), uploads intermediate chunks with `Content-Range: bytes start-end/*`,
  # finalizes on `#complete` with `Content-Range: bytes start-end/total` (or
  # `bytes */total` for empty objects), and sends `DELETE <session_uri>` on
  # `#abort` or upload failure.
  #
  # Instances are typically obtained via `GCSObjectStore#put_multipart`.
  #
  # ```
  # upload = store.put_multipart("exports/events.parquet")
  # begin
  #   upload.put_part(chunk1)
  #   upload.put_part(chunk2)
  #   upload.complete
  # rescue ex
  #   upload.abort
  #   raise ex
  # end
  # ```
  class GCSResumableUpload
    include MultipartUpload

    # Default upload chunk size (8 MiB, a multiple of GCS's 256 KiB quantum).
    DEFAULT_CHUNK_SIZE = 8 * 1024 * 1024 # 8 MiB (multiple of GCS 256 KiB quantum)

    # Owning `GCSObjectStore` instance.
    getter store : GCSObjectStore

    # Relative object path within `#store`.
    getter path : String

    # Fixed intermediate chunk size in bytes.
    getter chunk_size : Int32

    # MIME content type sent when initiating and uploading chunks.
    getter content_type : String

    # Resumable upload session URI returned by GCS, or `nil` until initiated.
    getter session_uri : String?

    # Total number of bytes committed to GCS so far.
    getter bytes_uploaded : Int64 = 0_i64

    # Total number of HTTP chunk PUT requests completed so far.
    getter chunks_uploaded : Int32 = 0

    # Returns `true` after the upload has been completed or aborted.
    getter? closed : Bool = false

    # Returns `true` if the upload was aborted.
    getter? aborted : Bool = false

    @if_generation_match : String?
    @buffer : Bytes
    @buf_len : Int32 = 0
    @mutex = Sync::Mutex.new

    # Creates a new `GCSResumableUpload` for `path` in `store`.
    #
    # Raises `ArgumentError` if `chunk_size` is not positive.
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

    # Appends `data` to the resumable upload, flushing full `chunk_size`
    # intermediate chunks to GCS as needed.
    #
    # Thread-safe. Automatically aborts the session and re-raises if an upload
    # error occurs. Raises `IO::Error` if the upload is already closed.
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

    # Flushes any remaining buffered bytes as the final `Content-Range` chunk
    # and commits the object in GCS.
    #
    # Raises `IO::Error` if the upload is already closed. Automatically aborts
    # the session and re-raises on failure.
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

    # Cancels the resumable upload session via `DELETE <session_uri>` if one
    # was initiated, and marks the upload as aborted and closed. Safe to call
    # more than once.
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

  # Streaming write-only `IO` used by `GCSObjectStore#open_write`.
  #
  # Buffers small payloads in memory and commits them with a single-shot media
  # upload on `#close`, or transparently spills to a streaming
  # `GCSResumableUpload` as soon as the written size reaches
  # `single_put_threshold`.
  #
  # ```
  # store.open_write("logs/2026-01-01.ndjson") do |io|
  #   io << %({"event":"started"}\n)
  #   io << %({"event":"finished"}\n)
  # end
  # ```
  class GCSWriteIO < IO
    # Total number of bytes written to this `IO` so far.
    getter bytes_written : Int64 = 0_i64

    # Returns `true` after `#close` or `#abort` has been called.
    getter? closed : Bool = false

    # Returns `true` if `#abort` was called or an error triggered an abort.
    getter? aborted : Bool = false

    @store : GCSObjectStore
    @path : String
    @chunk_size : Int32
    @single_put_threshold : Int64
    @content_type : String
    @buffer : IO::Memory
    @upload : GCSResumableUpload? = nil

    # Creates a new `GCSWriteIO` targeting `path` in `store`.
    def initialize(
      @store : GCSObjectStore,
      @path : String,
      @chunk_size : Int32 = GCSResumableUpload::DEFAULT_CHUNK_SIZE,
      @single_put_threshold : Int64 = GCSObjectStore::DEFAULT_MULTIPART_THRESHOLD,
      @content_type : String = "application/octet-stream",
    )
      @buffer = IO::Memory.new
    end

    # Always raises `IO::Error` because `GCSWriteIO` is write-only.
    def read(slice : Bytes) : Int32
      raise IO::Error.new("GCSWriteIO is write-only")
    end

    # Writes `slice` to the in-memory buffer or active `GCSResumableUpload`,
    # spilling to resumable upload automatically once `single_put_threshold` is
    # reached.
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

    # Finalizes the object in GCS (either via single-shot media upload or by
    # completing the underlying `GCSResumableUpload`) and marks this `IO`
    # closed. Safe to call more than once.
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

    # Discards buffered data, aborts any active `GCSResumableUpload`, and marks
    # this `IO` closed. Safe to call more than once.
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
