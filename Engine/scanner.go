package firmwaredirs

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-apfs/pkg/disk/gpt"
	"github.com/blacktop/go-apfs/types"
	"github.com/blacktop/ipsw/pkg/aea"
	ipswplist "github.com/blacktop/ipsw/pkg/plist"
)

const (
	rangeChunkSize       = int64(1 << 20) // 1 MiB HTTP range cache chunks
	rangeCacheMaxChunks  = 24             // 24 MiB maximum cached IPSW data
	maxDirectoryDepth    = 512
	maxDirectoryCount    = 500_000
	maxFileCount         = 2_000_000
	maxBuildManifestSize = 64 << 20
)

type scanResult struct {
	Build       string   `json:"build"`
	ProductType string   `json:"productType"`
	Image       string   `json:"image"`
	Requested   string   `json:"requestedPath"`
	Directories []string `json:"directories"`
	Files       []string `json:"files"`
	Logs        []string `json:"logs"`
	Error       string   `json:"error,omitempty"`
}

type progressResult struct {
	Logs     []string `json:"logs"`
	Finished bool     `json:"finished"`
}

var progressState struct {
	sync.RWMutex
	logs     []string
	finished bool
}

func resetProgress() {
	progressState.Lock()
	progressState.logs = nil
	progressState.finished = false
	progressState.Unlock()
}

// ResetProgressForScan clears the previous run's completion state before the
// SwiftUI layer starts polling for a new detached scan task.
func ResetProgressForScan() {
	resetProgress()
}

func appendProgress(line string) {
	progressState.Lock()
	progressState.logs = append(progressState.logs, line)
	progressState.Unlock()
}

func finishProgress() {
	progressState.Lock()
	progressState.finished = true
	progressState.Unlock()
}

// ProgressSnapshot returns the current engine log and completion state as JSON.
// It is polled by the Swift UI while ScanDirectories runs on a background task.
func ProgressSnapshot() string {
	progressState.RLock()
	snapshot := progressResult{
		Logs:     append([]string(nil), progressState.logs...),
		Finished: progressState.finished,
	}
	progressState.RUnlock()
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return `{"logs":[],"finished":true}`
	}
	return string(encoded)
}

// ScanDirectories returns a JSON result containing logs, directory paths, and regular file paths.
// It deliberately returns errors inside JSON so the UI can display the full
// execution log even when a stage fails.
func ScanDirectories(build, productType, requestedPath string) (output string) {
	resetProgress()
	result := &scanResult{
		Build:       strings.TrimSpace(build),
		ProductType: strings.TrimSpace(productType),
		Requested:   requestedPath,
		Directories: []string{},
		Files:       []string{},
		Logs:        []string{},
	}
	logf := func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		result.Logs = append(result.Logs, line)
		appendProgress(line)
	}
	defer func() {
		defer finishProgress()
		if recovered := recover(); recovered != nil {
			result.Error = fmt.Sprintf("internal panic: %v", recovered)
			logf("ERROR: %s", result.Error)
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			output = `{"error":"failed to encode scan result"}`
			return
		}
		output = string(encoded)
	}()

	if result.Build == "" || result.ProductType == "" {
		result.Error = "missing iOS build or device product type"
		logf("ERROR: %s", result.Error)
		return ""
	}
	cleanPath, err := normalizeDirectoryPath(requestedPath)
	if err != nil {
		result.Error = err.Error()
		logf("ERROR: %s", result.Error)
		return ""
	}
	result.Requested = cleanPath
	logf("Device: %s", result.ProductType)
	logf("Installed build: %s", result.Build)
	logf("Requested directory: %s", cleanPath)

	logf("Looking up the exact iOS build in AppleDB…")
	ipswURL, version, err := resolveIPSW(result.Build, result.ProductType)
	if err != nil {
		result.Error = err.Error()
		logf("ERROR: %s", result.Error)
		return ""
	}
	logf("Matched iOS %s (%s)", version, result.Build)
	logf("Selected the IPSW for %s", result.ProductType)

	logf("Opening the IPSW ZIP directory using HTTP range requests…")
	remote, err := newHTTPRangeReader(ipswURL)
	if err != nil {
		result.Error = fmt.Sprintf("open remote IPSW: %v", err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	archive, err := zip.NewReader(remote, remote.Size())
	if err != nil {
		result.Error = fmt.Sprintf("read IPSW ZIP index: %v", err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	logf("IPSW size: %.2f GiB; ZIP entries: %d", float64(remote.Size())/(1<<30), len(archive.File))

	logf("Reading BuildManifest.plist…")
	manifest, err := readBuildManifest(archive.File)
	if err != nil {
		result.Error = fmt.Sprintf("read BuildManifest: %v", err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	imagePath, err := filesystemImageForProduct(manifest, result.ProductType)
	if err != nil {
		result.Error = err.Error()
		logf("ERROR: %s", result.Error)
		return ""
	}
	result.Image = imagePath
	logf("Selected root filesystem image (RecoveryOS excluded): %s", imagePath)

	member, err := findStoredMember(archive.File, imagePath)
	if err != nil {
		result.Error = err.Error()
		logf("ERROR: %s", result.Error)
		return ""
	}
	dataOffset, err := member.DataOffset()
	if err != nil {
		result.Error = fmt.Sprintf("locate image data: %v", err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	imageSize := int64(member.UncompressedSize64)
	if dataOffset < 0 || dataOffset > remote.Size() || imageSize > remote.Size()-dataOffset {
		result.Error = "filesystem image is outside the IPSW archive"
		logf("ERROR: %s", result.Error)
		return ""
	}
	source := io.ReaderAt(io.NewSectionReader(remote, dataOffset, imageSize))
	logf("Reading image metadata (no full IPSW download)…")

	magic := make([]byte, 4)
	if _, err := source.ReadAt(magic, 0); err != nil {
		result.Error = fmt.Sprintf("read image header: %v", err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	if string(magic) == "AEA1" {
		logf("Detected AEA1-encrypted system image; resolving its official FCS key…")
		metadata, err := aea.ReadMetadata(source, imageSize)
		if err != nil {
			result.Error = fmt.Sprintf("read AEA metadata: %v", err)
			logf("ERROR: %s", result.Error)
			return ""
		}
		key, err := metadata.SymmetricKey(nil, "", "", false)
		if err != nil {
			result.Error = fmt.Sprintf("resolve AEA key: %v", err)
			logf("ERROR: %s", result.Error)
			return ""
		}
		decrypted, err := aea.NewReader(source, imageSize, key)
		if err != nil {
			result.Error = fmt.Sprintf("open AEA image: %v", err)
			logf("ERROR: %s", result.Error)
			return ""
		}
		source = decrypted
		imageSize = decrypted.Size()
		logf("AEA image opened as a random-access stream")
	} else {
		logf("Image is not AEA1-encrypted")
	}

	if imageSize >= 512 {
		footer := make([]byte, 4)
		if _, err := source.ReadAt(footer, imageSize-512); err == nil && string(footer) == "koly" {
			logf("Detected UDIF/DMG container; opening its APFS payload…")
			image, err := dmg.NewDMG(io.NewSectionReader(source, 0, imageSize))
			if err != nil {
				result.Error = fmt.Sprintf("open DMG: %v", err)
				logf("ERROR: %s", result.Error)
				return ""
			}
			if err := image.Load(); err != nil {
				result.Error = fmt.Sprintf("decode DMG block map: %v", err)
				logf("ERROR: %s", result.Error)
				return ""
			}
			source = image
			imageSize = int64(image.GetSize())
		}
	}

	logf("Locating the APFS container…")
	apfsSource, apfsSize, err := selectAPFSPartition(source, imageSize)
	if err != nil {
		result.Error = fmt.Sprintf("locate APFS container: %v", err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	filesystem, err := apfs.OpenReader(apfsSource, apfsSize)
	if err != nil {
		result.Error = fmt.Sprintf("open APFS filesystem: %v", err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	logf("APFS opened; reading directory records only")

	requested, err := lookupFollowingSymlinks(filesystem, cleanPath, 0)
	if err != nil {
		result.Error = fmt.Sprintf("directory %s was not found in this filesystem image: %v", cleanPath, err)
		logf("ERROR: %s", result.Error)
		return ""
	}
	if requested.Type != uint16(types.DT_DIR) {
		result.Error = fmt.Sprintf("%s is not a physical directory in the filesystem image", cleanPath)
		logf("ERROR: %s", result.Error)
		return ""
	}

	logf("Walking directory tree from %s…", cleanPath)
	if err := walkDirectories(filesystem, requested.ID, cleanPath, result, logf); err != nil {
		result.Error = err.Error()
		logf("ERROR: %s", result.Error)
		return ""
	}
	sort.Strings(result.Directories)
	sort.Strings(result.Files)
	requests, transferred := remote.Stats()
	logf("Finished: %d directories and %d files; %d HTTP range requests; %.2f MiB transferred", len(result.Directories), len(result.Files), requests, float64(transferred)/(1<<20))
	logf("Directory symlink aliases are included when their targets resolve to directories; symlink cycles are not traversed")
	return ""
}

func normalizeDirectoryPath(input string) (string, error) {
	value := strings.TrimSpace(input)
	if value == "" {
		return "", errors.New("enter a directory path, for example / or /System/Library")
	}
	if !strings.HasPrefix(value, "/") {
		return "", errors.New("directory path must start with /")
	}
	if strings.ContainsRune(value, '\\') || strings.ContainsRune(value, 0) {
		return "", errors.New("directory path contains an invalid character")
	}
	for _, component := range strings.Split(value, "/") {
		if component == ".." || component == "." {
			return "", errors.New("'.' and '..' path components are not allowed")
		}
	}
	clean := path.Clean(value)
	if clean == "." {
		clean = "/"
	}
	return clean, nil
}

type appleDBBuild struct {
	Version string `json:"version"`
	Build   string `json:"build"`
	Sources []struct {
		Type      string   `json:"type"`
		DeviceMap []string `json:"deviceMap"`
		Links     []struct {
			URL       string `json:"url"`
			Preferred bool   `json:"preferred"`
			Active    bool   `json:"active"`
		} `json:"links"`
	} `json:"sources"`
}

func resolveIPSW(build, productType string) (string, string, error) {
	endpoint := "https://api.appledb.dev/ios/iOS;" + url.PathEscape(build) + ".json"
	client := &http.Client{Timeout: 45 * time.Second}
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", err
	}
	request.Header.Set("User-Agent", "sendboxz/1.0")
	response, err := client.Do(request)
	if err != nil {
		return "", "", fmt.Errorf("AppleDB request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("AppleDB returned %s for build %s", response.Status, build)
	}
	var data appleDBBuild
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&data); err != nil {
		return "", "", fmt.Errorf("decode AppleDB response: %w", err)
	}
	if data.Build != "" && !strings.EqualFold(data.Build, build) {
		return "", "", fmt.Errorf("AppleDB build mismatch: requested %s, received %s", build, data.Build)
	}

	type candidate struct {
		link  string
		score int
	}
	var candidates []candidate
	for _, source := range data.Sources {
		if !strings.EqualFold(source.Type, "ipsw") {
			continue
		}
		deviceMatch := len(source.DeviceMap) == 0
		for _, device := range source.DeviceMap {
			if strings.EqualFold(device, productType) {
				deviceMatch = true
				break
			}
		}
		if !deviceMatch {
			continue
		}
		for _, link := range source.Links {
			if !strings.HasPrefix(strings.ToLower(link.URL), "https://") {
				continue
			}
			score := 0
			if link.Active {
				score += 2
			}
			if link.Preferred {
				score++
			}
			candidates = append(candidates, candidate{link: link.URL, score: score})
		}
	}
	if len(candidates) == 0 {
		return "", data.Version, fmt.Errorf("AppleDB has no IPSW link for %s on build %s", productType, build)
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].score > candidates[j].score })
	return candidates[0].link, data.Version, nil
}

func readBuildManifest(files []*zip.File) (*ipswplist.BuildManifest, error) {
	var selected *zip.File
	for _, file := range files {
		if strings.EqualFold(path.Base(file.Name), "BuildManifest.plist") && !strings.Contains(file.Name, "Restore") {
			selected = file
			break
		}
	}
	if selected == nil {
		return nil, errors.New("BuildManifest.plist not found in IPSW")
	}
	if selected.UncompressedSize64 > maxBuildManifestSize {
		return nil, fmt.Errorf("BuildManifest.plist is unexpectedly large (%d bytes)", selected.UncompressedSize64)
	}
	reader, err := selected.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, maxBuildManifestSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBuildManifestSize {
		return nil, errors.New("BuildManifest.plist exceeds safety limit")
	}
	return ipswplist.ParseBuildManifest(data)
}

func filesystemImageForProduct(manifest *ipswplist.BuildManifest, productType string) (string, error) {
	if manifest == nil {
		return "", errors.New("missing BuildManifest")
	}
	var candidates []string
	for _, identity := range manifest.BuildIdentities {
		if !strings.EqualFold(identity.ApProductType, productType) {
			continue
		}
		// BuildManifest contains several identities for the same product type.
		// RecoveryOS also has an "OS" component, but it is not the root
		// filesystem that the directory scanner must inspect.
		if strings.Contains(strings.ToLower(identity.Info.Variant), "recovery") {
			continue
		}
		entry, ok := identity.Manifest["OS"]
		if !ok || entry.Info == nil {
			continue
		}
		imagePath, ok := entry.Info["Path"].(string)
		if ok && imagePath != "" {
			candidates = append(candidates, imagePath)
		}
	}
	candidates = uniqueStrings(candidates)
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	if len(candidates) > 1 {
		return "", fmt.Errorf("multiple filesystem images match %s: %s", productType, strings.Join(candidates, ", "))
	}
	// Some multi-device packages use a shared identity without ApProductType.
	for _, identity := range manifest.BuildIdentities {
		entry, ok := identity.Manifest["OS"]
		if !ok || entry.Info == nil {
			continue
		}
		if strings.Contains(strings.ToLower(identity.Info.Variant), "recovery") {
			continue
		}
		imagePath, ok := entry.Info["Path"].(string)
		if ok && imagePath != "" {
			candidates = append(candidates, imagePath)
		}
	}
	candidates = uniqueStrings(candidates)
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no OS filesystem image found for %s", productType)
	}
	return "", fmt.Errorf("cannot uniquely select the filesystem image for %s (%d candidates)", productType, len(candidates))
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func findStoredMember(files []*zip.File, name string) (*zip.File, error) {
	var matches []*zip.File
	for _, file := range files {
		if file.Name == name {
			matches = append(matches, file)
		}
	}
	if len(matches) != 1 {
		return nil, fmt.Errorf("expected one IPSW member %q, found %d", name, len(matches))
	}
	member := matches[0]
	if member.Method != zip.Store || member.CompressedSize64 != member.UncompressedSize64 {
		return nil, fmt.Errorf("ranged APFS mode requires a stored ZIP member; %s uses compression method %d", name, member.Method)
	}
	return member, nil
}

func selectAPFSPartition(source io.ReaderAt, size int64) (io.ReaderAt, int64, error) {
	if size < gpt.SectorSize*2 {
		return nil, 0, io.ErrUnexpectedEOF
	}
	var header gpt.Header
	if err := binary.Read(io.NewSectionReader(source, gpt.SectorSize, gpt.SectorSize), binary.LittleEndian, &header); err != nil {
		return nil, 0, err
	}
	if string(header.Signature[:]) != gpt.Signature {
		return source, size, nil // APFS container without a GPT wrapper
	}
	sectors := uint64(size / gpt.SectorSize)
	if header.EntriesStart > sectors || header.EntriesCount > 4096 || header.EntriesSize < 128 || header.EntriesSize > 4096 {
		return nil, 0, errors.New("unsupported GPT partition table")
	}
	tableBytes := uint64(header.EntriesCount) * uint64(header.EntriesSize)
	if header.EntriesStart*gpt.SectorSize > uint64(size) || tableBytes > uint64(size)-header.EntriesStart*gpt.SectorSize {
		return nil, 0, errors.New("GPT partition table exceeds image bounds")
	}
	table := make([]byte, int(tableBytes))
	if _, err := source.ReadAt(table, int64(header.EntriesStart*gpt.SectorSize)); err != nil {
		return nil, 0, err
	}
	for offset := 0; offset+int(header.EntriesSize) <= len(table); offset += int(header.EntriesSize) {
		var partition gpt.Partition
		if err := binary.Read(bytes.NewReader(table[offset:offset+int(header.EntriesSize)]), binary.LittleEndian, &partition); err != nil {
			return nil, 0, err
		}
		if partition.Type.String() != gpt.Apple_APFS {
			continue
		}
		if partition.StartingLBA > partition.EndingLBA || partition.EndingLBA >= sectors {
			return nil, 0, errors.New("invalid APFS partition bounds")
		}
		partitionSize := int64((partition.EndingLBA - partition.StartingLBA + 1) * gpt.SectorSize)
		return io.NewSectionReader(source, int64(partition.StartingLBA*gpt.SectorSize), partitionSize), partitionSize, nil
	}
	return nil, 0, errors.New("no Apple APFS partition found")
}

// lookupFollowingSymlinks resolves path components without using the live
// filesystem. Only APFS directory records and symlink targets from this image
// are consulted. A bounded hop count prevents malicious/corrupt link cycles.
func lookupFollowingSymlinks(filesystem *apfs.Reader, requestedPath string, symlinkHops int) (apfs.Entry, error) {
	if symlinkHops > 40 {
		return apfs.Entry{}, errors.New("symbolic link resolution exceeded 40 hops")
	}
	clean := path.Clean(requestedPath)
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	root := apfs.Entry{Name: "/", ID: types.ROOT_DIR_INO_NUM, Type: uint16(types.DT_DIR)}
	current := root
	currentPath := "/"
	components := strings.Split(strings.Trim(clean, "/"), "/")
	if len(components) == 1 && components[0] == "" {
		return root, nil
	}
	for index, component := range components {
		entries, err := filesystem.ReadDirID(current.ID)
		if err != nil {
			return apfs.Entry{}, fmt.Errorf("read %s: %w", currentPath, err)
		}
		var found *apfs.Entry
		for i := range entries {
			if entries[i].Name == component {
				entry := entries[i]
				found = &entry
				break
			}
		}
		if found == nil {
			return apfs.Entry{}, fmt.Errorf("path component not found: %s", component)
		}
		if found.Type == uint16(types.DT_LNK) {
			target, err := filesystem.Readlink(found.ID)
			if err != nil {
				return apfs.Entry{}, fmt.Errorf("read symlink %s: %w", path.Join(currentPath, component), err)
			}
			if strings.HasPrefix(target, "/") {
				currentPath = path.Clean(target)
			} else {
				currentPath = path.Clean(path.Join(currentPath, target))
			}
			if index+1 < len(components) {
				currentPath = path.Join(currentPath, path.Join(components[index+1:]...))
			}
			currentPath = path.Clean(currentPath)
			if isExcludedDirectory(currentPath) {
				return apfs.Entry{}, fmt.Errorf("path resolves into excluded directory tree: %s", currentPath)
			}
			return lookupFollowingSymlinks(filesystem, currentPath, symlinkHops+1)
		}
		if index+1 < len(components) && found.Type != uint16(types.DT_DIR) {
			return apfs.Entry{}, fmt.Errorf("%s is not a directory", path.Join(currentPath, component))
		}
		current = *found
		currentPath = path.Join(currentPath, component)
	}
	return current, nil
}

var excludedDirectoryPaths = []string{
	"/System/Library",
	"/System/Developer",
	"/System/Cryptexes",
	"/private/preboot/Cryptexes",
	"/usr/lib",
	"/usr/share",
}

// isExcludedDirectory matches an excluded directory and every path beneath it.
// path.Clean keeps the comparison stable for paths built from APFS entry names.
func isExcludedDirectory(candidate string) bool {
	clean := path.Clean(candidate)
	for _, excluded := range excludedDirectoryPaths {
		if clean == excluded || strings.HasPrefix(clean, excluded+"/") {
			return true
		}
	}
	return false
}

func walkDirectories(filesystem *apfs.Reader, rootID uint64, rootPath string, result *scanResult, logf func(string, ...any)) error {
	ancestors := make(map[uint64]bool)
	result.Directories = append(result.Directories, rootPath)
	var walk func(uint64, string, int) error
	walk = func(id uint64, currentPath string, depth int) error {
		if depth > maxDirectoryDepth {
			return fmt.Errorf("directory nesting exceeds safety limit (%d)", maxDirectoryDepth)
		}
		if ancestors[id] {
			return fmt.Errorf("APFS directory cycle detected at %s", currentPath)
		}
		ancestors[id] = true
		defer delete(ancestors, id)
		entries, err := filesystem.ReadDirID(id)
		if err != nil {
			return fmt.Errorf("read directory %s: %w", currentPath, err)
		}
		for _, entry := range entries {
			entryPath := path.Join(currentPath, entry.Name)
			if isExcludedDirectory(entryPath) {
				logf("Skipping excluded directory tree: %s", entryPath)
				continue
			}
			directoryID := entry.ID
			if entry.Type == uint16(types.DT_REG) {
				result.Files = append(result.Files, entryPath)
				if len(result.Files) > maxFileCount {
					return fmt.Errorf("file count exceeded safety limit (%d)", maxFileCount)
				}
				if len(result.Files)%1000 == 0 {
					logf("Found %d files…", len(result.Files))
				}
				continue
			}
			if entry.Type == uint16(types.DT_LNK) {
				// Preserve the original behavior: follow a symlink only when its
				// target resolves to a real directory inside this APFS image.
				target, linkErr := filesystem.Readlink(entry.ID)
				if linkErr != nil {
					logf("Skipping unreadable symlink %s: %v", entryPath, linkErr)
					continue
				}
				targetPath := target
				if !strings.HasPrefix(targetPath, "/") {
					targetPath = path.Join(currentPath, targetPath)
				}
				targetPath = path.Clean(targetPath)
				if isExcludedDirectory(targetPath) {
					logf("Skipping symlink into excluded directory tree: %s -> %s", entryPath, targetPath)
					continue
				}
				resolved, resolveErr := lookupFollowingSymlinks(filesystem, targetPath, 0)
				if resolveErr != nil || resolved.Type != uint16(types.DT_DIR) {
					continue
				}
				directoryID = resolved.ID
			} else if entry.Type != uint16(types.DT_DIR) {
				continue
			}
			result.Directories = append(result.Directories, entryPath)
			if len(result.Directories) > maxDirectoryCount {
				return fmt.Errorf("directory count exceeded safety limit (%d)", maxDirectoryCount)
			}
			if len(result.Directories)%250 == 0 {
				logf("Found %d directories…", len(result.Directories))
			}
			if ancestors[directoryID] {
				logf("Not descending into directory cycle at %s", entryPath)
				continue
			}
			if err := walk(directoryID, entryPath, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(rootID, rootPath, 0); err != nil {
		return err
	}
	return nil
}
