package firmwaredirs

import (
	"container/list"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rangeChunk struct {
	index int64
	data  []byte
}

type httpRangeReader struct {
	url      string
	client   *http.Client
	size     int64
	mu       sync.Mutex
	lru      *list.List
	entries  map[int64]*list.Element
	requests int64
	bytes    int64
}

func newHTTPRangeReader(sourceURL string) (*httpRangeReader, error) {
	client := &http.Client{Timeout: 90 * time.Second}
	reader := &httpRangeReader{
		url:     sourceURL,
		client:  client,
		lru:     list.New(),
		entries: make(map[int64]*list.Element),
	}

	// Probe with a one-byte range. This both discovers the total length and
	// verifies that the CDN supports ranged access before a large transfer starts.
	request, err := http.NewRequest(http.MethodGet, sourceURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Range", "bytes=0-0")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "sendboxz/1.0")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("firmware CDN does not support HTTP range requests (status %s)", response.Status)
	}
	contentRange := strings.TrimSpace(response.Header.Get("Content-Range"))
	if !strings.HasPrefix(contentRange, "bytes 0-0/") {
		return nil, fmt.Errorf("CDN returned an unexpected Content-Range header: %q", contentRange)
	}
	separator := strings.LastIndex(contentRange, "/")
	if separator < 0 {
		return nil, fmt.Errorf("CDN returned an invalid Content-Range header: %q", contentRange)
	}
	total, err := strconv.ParseInt(contentRange[separator+1:], 10, 64)
	if err != nil || total <= 0 {
		return nil, fmt.Errorf("CDN returned an invalid archive size: %q", contentRange)
	}
	probe, err := io.ReadAll(io.LimitReader(response.Body, 2))
	if err != nil || len(probe) != 1 {
		return nil, fmt.Errorf("failed to validate range request response")
	}
	reader.size = total
	reader.requests = 1
	reader.bytes = 1
	return reader, nil
}

func (r *httpRangeReader) Size() int64 { return r.size }

func (r *httpRangeReader) Stats() (int64, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests, r.bytes
}

func (r *httpRangeReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, fmt.Errorf("negative range offset")
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	if offset >= r.size {
		return 0, io.EOF
	}
	want := len(buffer)
	if int64(want) > r.size-offset {
		want = int(r.size - offset)
	}
	copied := 0
	for copied < want {
		absolute := offset + int64(copied)
		chunkIndex := absolute / rangeChunkSize
		chunkOffset := int(absolute % rangeChunkSize)
		chunk, err := r.getChunk(chunkIndex)
		if err != nil {
			return copied, err
		}
		if chunkOffset >= len(chunk) {
			return copied, io.EOF
		}
		n := copy(buffer[copied:want], chunk[chunkOffset:])
		copied += n
	}
	if copied < len(buffer) {
		return copied, io.EOF
	}
	return copied, nil
}

func (r *httpRangeReader) getChunk(index int64) ([]byte, error) {
	r.mu.Lock()
	if element, ok := r.entries[index]; ok {
		r.lru.MoveToFront(element)
		data := element.Value.(*rangeChunk).data
		r.mu.Unlock()
		return data, nil
	}
	r.mu.Unlock()

	start := index * rangeChunkSize
	end := start + rangeChunkSize - 1
	if end >= r.size {
		end = r.size - 1
	}
	request, err := http.NewRequest(http.MethodGet, r.url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "sendboxz/1.0")
	response, err := r.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("range request %d-%d failed: %s", start, end, response.Status)
	}
	expectedRange := fmt.Sprintf("bytes %d-%d/%d", start, end, r.size)
	if actualRange := strings.TrimSpace(response.Header.Get("Content-Range")); actualRange != expectedRange {
		return nil, fmt.Errorf("unexpected Content-Range for bytes %d-%d: %q", start, end, actualRange)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, end-start+2))
	if err != nil {
		return nil, err
	}
	expected := int(end - start + 1)
	if len(data) != expected {
		return nil, fmt.Errorf("short HTTP range read: expected %d bytes, received %d", expected, len(data))
	}

	r.mu.Lock()
	r.requests++
	r.bytes += int64(len(data))
	if existing, ok := r.entries[index]; ok {
		r.lru.MoveToFront(existing)
		cached := existing.Value.(*rangeChunk).data
		r.mu.Unlock()
		return cached, nil
	}
	element := r.lru.PushFront(&rangeChunk{index: index, data: data})
	r.entries[index] = element
	for r.lru.Len() > rangeCacheMaxChunks {
		oldest := r.lru.Back()
		if oldest == nil {
			break
		}
		delete(r.entries, oldest.Value.(*rangeChunk).index)
		r.lru.Remove(oldest)
	}
	r.mu.Unlock()
	return data, nil
}
