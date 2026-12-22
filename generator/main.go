package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	firebase "firebase.google.com/go/v4"
	"firebase.google.com/go/v4/messaging"
	"google.golang.org/api/option"
	"gopkg.in/yaml.v3"
)

// FlexTags handles both string and slice tags in YAML
type FlexTags []string

func (f *FlexTags) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err == nil {
		parts := strings.Split(s, ",")
		for _, p := range parts {
			trimmed := strings.TrimSpace(p)
			if trimmed != "" {
				*f = append(*f, trimmed)
			}
		}
		return nil
	}
	var sl []string
	if err := value.Decode(&sl); err == nil {
		*f = sl
		return nil
	}
	return nil
}

// Template represents the partial structure of a Nuclei YAML template
type Template struct {
	ID   string `yaml:"id"`
	Info struct {
		Name           string         `yaml:"name"`
		Severity       string         `yaml:"severity"`
		Description    string         `yaml:"description"`
		Tags           FlexTags       `yaml:"tags"`
		Classification map[string]any `yaml:"classification"`
	} `yaml:"info"`
	HTTP       []any `yaml:"http"`
	Requests   []any `yaml:"requests"`
	Javascript []any `yaml:"javascript"`
	Headless   []any `yaml:"headless"`
	Code       []any `yaml:"code"`
	TCP        []any `yaml:"tcp"`
	Network    []any `yaml:"network"`
	DNS        []any `yaml:"dns"`
	SSL        []any `yaml:"ssl"`
	Websocket  []any `yaml:"websocket"`
	Whois      []any `yaml:"whois"`
	File       []any `yaml:"file"`
}

func (t *Template) isPureHTTP() bool {
	return (len(t.HTTP) > 0 || len(t.Requests) > 0) &&
		len(t.Javascript) == 0 &&
		len(t.Headless) == 0 &&
		len(t.Code) == 0 &&
		len(t.TCP) == 0 &&
		len(t.Network) == 0 &&
		len(t.DNS) == 0 &&
		len(t.SSL) == 0 &&
		len(t.Websocket) == 0 &&
		len(t.Whois) == 0 &&
		len(t.File) == 0
}

// CVSEntry is the schema for cves.json (JSONLines)
type CVSEntry struct {
	ID       string `json:"ID"`
	Info     any    `json:"Info"`
	FilePath string `json:"file_path"`
}

func main() {
	notifyCount := flag.Int("notify", -1, "Send FCM notification for N new templates and exit")
	flag.Parse()

	if *notifyCount >= 0 {
		if *notifyCount > 0 && os.Getenv("FIREBASE_SERVICE_ACCOUNT") != "" {
			notifyFCM(*notifyCount)
		} else {
			fmt.Println("Skipping FCM notification (no new templates or missing FIREBASE_SERVICE_ACCOUNT).")
		}
		return
	}

	startTime := time.Now()

	// Paths
	upstreamRoot := "../upstream"
	verifiedCSVPath := "../verified.csv"
	unverifiedCSVPath := "../unverified.csv"
	changedCSVPath := "../changed_after_verified.csv"
	cvesJsonPath := "../cves.json"
	checksumPath := "../cves.json-checksum.txt"
	tagsIndexPath := "../tags-index.json"
	helpersRoot := "../helpers"
	helpersManifestPath := "../helpers-manifest.json"
	helpersChecksumPath := "../helpers-checksum.txt"

	// 0. Store old checksum and existing file paths before regenerating cves.json
	oldChecksum := ""
	if data, err := os.ReadFile(checksumPath); err == nil {
		oldChecksum = strings.TrimSpace(string(data))
	}
	oldPaths := loadExistingPaths(cvesJsonPath)

	verifiedRoot := "../altmap_verified"
	changedVerifiedRoot := filepath.Join(verifiedRoot, "changed")
	failedRoot := "../altmap_failed"
	failedCSVPath := "../failed.csv"

	// 1. Load Verified templates from CSV
	verifiedMap := make(map[string]string) // ID -> relative path
	vFile, err := os.Open(verifiedCSVPath)
	if err == nil {
		reader := csv.NewReader(vFile)
		records, _ := reader.ReadAll()
		for _, row := range records {
			if len(row) >= 2 {
				// ID -> Path (as specified in CSV)
				verifiedMap[row[0]] = row[1]
			}
		}
		vFile.Close()
	}

	// 1.5. Load Failed templates from altmap_failed directory
	failedMap := make(map[string]bool)
	var failedList [][]string
	filepath.Walk(failedRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err == nil {
			var t Template
			if err := yaml.Unmarshal(data, &t); err == nil {
				failedMap[t.ID] = true
				relPath, _ := filepath.Rel(failedRoot, path)
				failedList = append(failedList, []string{t.ID, relPath})
			}
		}
		return nil
	})

	// 2. Data structures for output
	var cveEntries []CVSEntry
	var unverifiedList [][]string
	var changedList [][]string
	tagMap := make(map[string][]string)

	// 3. Walk upstream/http to find all available templates
	filepath.Walk(upstreamRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return nil
		}

		// Calculate relative path (e.g., http/cves/...)
		relPath, _ := filepath.Rel(upstreamRoot, path)

		// Determine the source of truth for this template
		var templateData []byte
		var finalFilePath string

		// 1. Read the upstream file first to get the ID
		templateData, err = os.ReadFile(path)
		if err != nil {
			return nil
		}

		var t Template
		if err := yaml.Unmarshal(templateData, &t); err != nil {
			fmt.Printf("Warning: Failed to parse %s: %v\n", path, err)
			return nil
		}

		// Skip non-pure-HTTP templates
		if !t.isPureHTTP() {
			return nil
		}

		// 2.5. Skip if this template is in the failed list
		if failedMap[t.ID] {
			return nil
		}

		// 2. Check if this template is verified (by ID)
		isVerified := false
		var csvPath string
		if p, ok := verifiedMap[t.ID]; ok {
			isVerified = true
			csvPath = p
		}

		// Priority 1: User-Edited Version (Modified by user)
		changedPath := filepath.Join(changedVerifiedRoot, relPath)
		if _, err := os.Stat(changedPath); err == nil {
			templateData, _ = os.ReadFile(changedPath)
			finalFilePath = filepath.Join("altmap_verified/changed", relPath)
			yaml.Unmarshal(templateData, &t)
		} else if isVerified && csvPath != "" {
			// Priority 2: Verified Snapshot (as specified in CSV)
			vPath := filepath.Join("..", csvPath)
			if data, err := os.ReadFile(vPath); err == nil {
				templateData = data
				finalFilePath = csvPath
				// Re-parse to get the snapshot's name/metadata
				yaml.Unmarshal(templateData, &t)
			} else {
				// Fallback to upstream if verified file is missing
				finalFilePath = filepath.Join("upstream", relPath)
			}
		} else {
			// Priority 3: Upstream Version
			finalFilePath = filepath.Join("upstream", relPath)
		}

		if !isVerified {
			unverifiedList = append(unverifiedList, []string{t.ID, relPath})
			t.Info.Name = "[unverified] " + t.Info.Name
		} else {
			// Change detection: compare upstream vs the path provided in CSV
			checkUpstreamChanges(path, csvPath, &changedList, t.ID)
		}

		// Prepare Info object for JSON
		infoObj := map[string]any{
			"Name":           t.Info.Name,
			"Severity":       t.Info.Severity,
			"Description":    t.Info.Description,
			"Tags":           strings.Join(t.Info.Tags, ","),
			"Classification": t.Info.Classification,
		}

		// Create CVSEntry
		entry := CVSEntry{
			ID:       t.ID,
			Info:     infoObj,
			FilePath: finalFilePath,
		}
		cveEntries = append(cveEntries, entry)

		// Populate tags for tagMap
		for _, tag := range t.Info.Tags {
			if tag != "" {
				tagMap[tag] = append(tagMap[tag], finalFilePath)
			}
		}

		return nil
	})

	// Count genuinely new template file paths compared to previous cves.json
	newCount := 0
	for _, entry := range cveEntries {
		if !oldPaths[entry.FilePath] {
			newCount++
		}
	}

	// 4. Write cves.json (JSONLines format)
	f, _ := os.Create(cvesJsonPath)
	bw := bufio.NewWriter(f)
	for _, entry := range cveEntries {
		jsonData, _ := json.Marshal(entry)
		bw.Write(jsonData)
		bw.WriteString("\n")
	}
	bw.Flush()
	f.Close()

	// 6. Write unverified.csv
	writeCSV(unverifiedCSVPath, unverifiedList)

	// 7. Write changed_after_verified.csv
	writeCSV(changedCSVPath, changedList)

	// 7.5. Write failed.csv
	writeCSV(failedCSVPath, failedList)

	// 8. Generate New Checksum
	newChecksum := genChecksum(cvesJsonPath, checksumPath)

	// 9. Write tags-index.json
	tagsOutput := map[string]any{
		"scope":        "http",
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"tags":         tagMap,
	}
	tagsJson, _ := json.MarshalIndent(tagsOutput, "", "  ")
	os.WriteFile(tagsIndexPath, tagsJson, 0644)

	// 9.5. Generate helpers manifest & checksum
	helpersCount := generateHelpersManifest(helpersRoot, helpersManifestPath, helpersChecksumPath)

	fmt.Printf("Done in %v. Processed %d templates (%d new, checksum changed: %v, %d helper files).\n",
		time.Since(startTime), len(cveEntries), newCount, oldChecksum != newChecksum, helpersCount)

	// 10. Expose new_count to GitHub Actions so FCM notification runs ONLY after push & CDN purge
	if outputPath := os.Getenv("GITHUB_OUTPUT"); outputPath != "" {
		outFile, err := os.OpenFile(outputPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			fmt.Printf("Warning: Failed to open GITHUB_OUTPUT (%s): %v\n", outputPath, err)
			return
		}
		defer outFile.Close()
		fmt.Fprintf(outFile, "new_count=%d\n", newCount)
	}
}

func loadExistingPaths(cvesJsonPath string) map[string]bool {
	paths := make(map[string]bool)
	f, err := os.Open(cvesJsonPath)
	if err != nil {
		return paths
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var entry struct {
			FilePath string `json:"file_path"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &entry); err == nil && entry.FilePath != "" {
			paths[entry.FilePath] = true
		}
	}
	return paths
}

func notifyFCM(newCount int) {
	ctx := context.Background()

	// Read service account from environment variable (passed from GitHub Secrets)
	opt := option.WithCredentialsJSON([]byte(os.Getenv("FIREBASE_SERVICE_ACCOUNT")))

	app, err := firebase.NewApp(ctx, nil, opt)
	if err != nil {
		fmt.Printf("Error initializing firebase: %v\n", err)
		return
	}

	client, err := app.Messaging(ctx)
	if err != nil {
		fmt.Printf("Error getting Messaging client: %v\n", err)
		return
	}

	body := fmt.Sprintf("%d new vulnerability templates are available. Open the app to update your local cache.", newCount)
	if newCount == 1 {
		body = "1 new vulnerability template is available. Open the app to update your local cache."
	}

	// Message to broadcast to all users subscribed to "security_updates"
	message := &messaging.Message{
		Notification: &messaging.Notification{
			Title: "New Templates available!",
			Body:  body,
		},
		Android: &messaging.AndroidConfig{
			Notification: &messaging.AndroidNotification{
				ChannelID: "altmap_updates_channel",
			},
		},
		Topic: "security_updates",
	}

	response, err := client.Send(ctx, message)
	if err != nil {
		fmt.Printf("Error sending message: %v\n", err)
		return
	}

	fmt.Printf("Successfully sent FCM message: %s\n", response)
}

func checkUpstreamChanges(upstreamPath, csvPath string, changedList *[][]string, id string) {
	if csvPath == "" {
		return
	}
	// Path in CSV might be "altmap_verified/file.yaml" or just "file.yaml"
	// We need to ensure it's relative to the repo root
	verifiedSnapshotPath := filepath.Join("..", csvPath)

	// If it doesn't exist, we don't have a baseline to compare against
	if _, err := os.Stat(verifiedSnapshotPath); os.IsNotExist(err) {
		return
	}

	// Compare file contents
	uData, _ := os.ReadFile(upstreamPath)
	vData, _ := os.ReadFile(verifiedSnapshotPath)

	if !bytes.Equal(uData, vData) {
		// Store the relPath (from upstream) so user knows which file changed
		// We use filepath.Rel just to be safe though upstreamPath is already relative to generator/
		relPath, _ := filepath.Rel("../upstream", upstreamPath)
		*changedList = append(*changedList, []string{id, relPath})
	}
}

func generateHelpersManifest(helpersRoot, manifestPath, checksumPath string) int {
	manifest := make(map[string]string)
	if info, err := os.Stat(helpersRoot); err != nil || !info.IsDir() {
		fmt.Printf("Note: helpers directory not found at %s; skipping manifest.\n", helpersRoot)
		return 0
	}

	parentDir := filepath.Dir(helpersRoot)
	_ = filepath.Walk(helpersRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		if base == ".DS_Store" || strings.HasPrefix(base, ".git") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			fmt.Printf("Warning: Failed to open helper %s: %v\n", path, err)
			return nil
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		f.Close()
		if copyErr != nil {
			fmt.Printf("Warning: Failed to hash helper %s: %v\n", path, copyErr)
			return nil
		}
		rel, err := filepath.Rel(parentDir, path)
		if err != nil {
			return nil
		}
		manifest[filepath.ToSlash(rel)] = fmt.Sprintf("%x", h.Sum(nil))
		return nil
	})

	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fmt.Printf("Warning: Failed to marshal helpers manifest: %v\n", err)
		return 0
	}
	if err := os.WriteFile(manifestPath, append(data, '\n'), 0644); err != nil {
		fmt.Printf("Warning: Failed to write helpers manifest: %v\n", err)
		return 0
	}
	genChecksum(manifestPath, checksumPath)
	return len(manifest)
}

func genChecksum(filePath, outputPath string) string {
	f, _ := os.Open(filePath)
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	checksum := fmt.Sprintf("%x", h.Sum(nil))
	os.WriteFile(outputPath, []byte(checksum), 0644)
	return checksum
}

func writeCSV(path string, data [][]string) {
	f, _ := os.Create(path)
	defer f.Close()
	w := csv.NewWriter(f)
	w.WriteAll(data)
}
