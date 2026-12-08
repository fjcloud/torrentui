package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// C411SearchResult is a single Torznab search hit exposed to the UI.
type C411SearchResult struct {
	InfoHash  string `json:"infoHash"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Seeders   int    `json:"seeders"`
	Leechers  int    `json:"leechers"`
	Grabs     int    `json:"grabs"`
	Category  string `json:"category"`
	Link      string `json:"link"`
	Freeleech bool   `json:"freeleech"`
}

type torznabRSS struct {
	Channel struct {
		Items []torznabItem `xml:"item"`
	} `xml:"channel"`
}

type torznabItem struct {
	Title     string
	Link      string
	Comments  string
	Size      int64
	Enclosure torznabEnclosure
	attrs     map[string]string
}

type torznabEnclosure struct {
	URL    string `xml:"url,attr"`
	Length int64  `xml:"length,attr"`
}

func (it *torznabItem) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	it.attrs = make(map[string]string)
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "title":
				var v string
				if err := d.DecodeElement(&v, &t); err != nil {
					return err
				}
				it.Title = v
			case "link":
				var v string
				if err := d.DecodeElement(&v, &t); err != nil {
					return err
				}
				it.Link = v
			case "comments":
				var v string
				if err := d.DecodeElement(&v, &t); err != nil {
					return err
				}
				it.Comments = v
			case "size":
				var v int64
				if err := d.DecodeElement(&v, &t); err != nil {
					return err
				}
				it.Size = v
			case "enclosure":
				var enc torznabEnclosure
				if err := d.DecodeElement(&enc, &t); err != nil {
					return err
				}
				it.Enclosure = enc
			case "attr":
				var name, value string
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "name":
						name = a.Value
					case "value":
						value = a.Value
					}
				}
				if name != "" {
					it.attrs[name] = value
				}
				if err := d.Skip(); err != nil {
					return err
				}
			default:
				if err := d.Skip(); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if t == start.End() {
				return nil
			}
		}
	}
}

func (it torznabItem) attr(name string) string {
	if it.attrs == nil {
		return ""
	}
	return it.attrs[name]
}

func (s *Server) c411Enabled() bool {
	return s.config.C411APIKey != ""
}

func (s *Server) c411Get(rawURL string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.config.C411APIKey)
	req.Header.Set("User-Agent", "torrentui/1.0")

	client := &http.Client{Timeout: 60 * time.Second}
	return client.Do(req)
}

// handleC411Status handles GET /api/c411/status
func (s *Server) handleC411Status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"enabled": s.c411Enabled(),
		"url":     s.config.C411URL,
	})
}

// handleC411Search handles GET /api/c411/search?q=...
func (s *Server) handleC411Search(w http.ResponseWriter, r *http.Request) {
	if !s.c411Enabled() {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("C411 search not configured"), "Set C411_API_KEY to enable")
		return
	}

	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if query == "" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("query required"), "")
		return
	}

	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}

	params := url.Values{}
	params.Set("t", "search")
	params.Set("q", query)
	params.Set("limit", strconv.Itoa(limit))
	params.Set("apikey", s.config.C411APIKey)
	if cat := r.URL.Query().Get("cat"); cat != "" {
		params.Set("cat", cat)
	}

	apiURL := strings.TrimRight(s.config.C411URL, "/") + "/api?" + params.Encode()
	resp, err := s.c411Get(apiURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Errorf("failed to reach C411"), err.Error())
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Errorf("failed to read C411 response"), "")
		return
	}
	if resp.StatusCode != http.StatusOK {
		writeError(w, http.StatusBadGateway, fmt.Errorf("C411 search failed: %s", resp.Status), string(body))
		return
	}

	var feed torznabRSS
	if err := xml.Unmarshal(body, &feed); err != nil {
		writeError(w, http.StatusBadGateway, fmt.Errorf("invalid C411 response"), err.Error())
		return
	}

	results := make([]C411SearchResult, 0, len(feed.Channel.Items))
	for _, it := range feed.Channel.Items {
		infoHash := strings.ToLower(it.attr("infohash"))
		if infoHash == "" {
			continue
		}
		seeders, _ := strconv.Atoi(it.attr("seeders"))
		peers, _ := strconv.Atoi(it.attr("peers"))
		leechers, _ := strconv.Atoi(it.attr("leechers"))
		if it.attr("leechers") == "" && peers >= seeders {
			leechers = peers - seeders
		}
		grabs, _ := strconv.Atoi(it.attr("grabs"))
		size := it.Size
		if size == 0 {
			if v := it.attr("size"); v != "" {
				size, _ = strconv.ParseInt(v, 10, 64)
			}
			if size == 0 {
				size = it.Enclosure.Length
			}
		}
		dlFactor, _ := strconv.ParseFloat(it.attr("downloadvolumefactor"), 64)
		// Public page URL only — never expose Torznab download URLs (they embed the API key).
		pageURL := it.Comments
		if pageURL == "" {
			pageURL = strings.TrimRight(s.config.C411URL, "/") + "/torrents/" + infoHash
		}
		results = append(results, C411SearchResult{
			InfoHash:  infoHash,
			Name:      it.Title,
			Size:      size,
			Seeders:   seeders,
			Leechers:  leechers,
			Grabs:     grabs,
			Category:  it.attr("category"),
			Link:      pageURL,
			Freeleech: dlFactor == 0,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(results)
}

// handleC411Add handles POST /api/c411/add/{infoHash}
func (s *Server) handleC411Add(w http.ResponseWriter, r *http.Request) {
	if !s.c411Enabled() {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("C411 search not configured"), "Set C411_API_KEY to enable")
		return
	}

	infoHash := strings.TrimPrefix(r.URL.Path, "/api/c411/add/")
	infoHash = strings.ToLower(strings.TrimSpace(infoHash))
	if err := validateInfoHash(infoHash); err != nil {
		writeError(w, http.StatusBadRequest, err, "")
		return
	}

	params := url.Values{}
	params.Set("t", "get")
	params.Set("id", infoHash)
	params.Set("apikey", s.config.C411APIKey)
	dlURL := strings.TrimRight(s.config.C411URL, "/") + "/api?" + params.Encode()

	resp, err := s.c411Get(dlURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Errorf("failed to download torrent from C411"), err.Error())
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Errorf("failed to read torrent from C411"), "")
		return
	}
	if resp.StatusCode != http.StatusOK {
		writeError(w, http.StatusBadGateway, fmt.Errorf("C411 download failed: %s", resp.Status), string(body))
		return
	}

	tmpFile, err := os.CreateTemp("", "c411_*.torrent")
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("failed to create temp file"), "")
		return
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.Write(body); err != nil {
		tmpFile.Close()
		writeError(w, http.StatusInternalServerError, fmt.Errorf("failed to write temp file"), "")
		return
	}
	tmpFile.Close()

	t, err := s.client.AddTorrentFromFile(tmpFile.Name())
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("invalid torrent file from C411"), err.Error())
		return
	}

	<-t.GotInfo()
	t.DownloadAll()
	t.AllowDataUpload()

	// Persist .torrent for reload after restart
	torrentsDir := filepath.Join(s.config.DataDir, "torrents")
	os.MkdirAll(torrentsDir, 0755)
	persistentPath := filepath.Join(torrentsDir, t.InfoHash().HexString()+".torrent")
	if err := os.WriteFile(persistentPath, body, 0644); err != nil {
		log.Printf("[warn] persist c411 torrent: %v", err)
	}

	log.Printf("Added torrent from C411: %s (%s)", t.Name(), t.InfoHash().HexString())

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(s.torrentToAPI(t))
}
