package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"time"

	"github.com/hashicorp/mdns"
)

// discoverPeers browses _ghost._tcp on mDNS and returns all found peers
// within the given timeout. Blocks until mdns.Query returns, then drains
// any remaining entries from the channel.
func discoverPeers(timeout time.Duration) []*mdns.ServiceEntry {

	entriesCh := make(chan *mdns.ServiceEntry, 16)

	params := mdns.DefaultParams("_ghost._tcp")
	params.Timeout = timeout
	params.Entries = entriesCh
	params.DisableIPv6 = true

	done := make(chan struct{})
	go func() {
		mdns.Query(params) //nolint:errcheck
		close(done)
	}()

	var peers []*mdns.ServiceEntry
	for {
		select {
		case entry := <-entriesCh:
			if entry != nil {
				peers = append(peers, entry)
			}
		case <-done:
			// drain any entries that arrived just before done closed
			for {
				select {
				case entry := <-entriesCh:
					if entry != nil {
						peers = append(peers, entry)
					}
				default:
					return peers
				}
			}
		}
	}
}

// filenameFromResponse extracts the filename from a Content-Disposition header.
func filenameFromResponse(resp *http.Response) string {

	cd := resp.Header.Get("Content-Disposition")
	if cd == "" {
		return ""
	}

	_, params, err := mime.ParseMediaType(cd)
	if err != nil {
		return ""
	}

	return params["filename"]
}

// tryPeer hits the given endpoint on a peer and returns the response if
// the peer replies 200. Caller must close resp.Body on success.
func tryPeer(peer *mdns.ServiceEntry, endpoint string) (*http.Response, error) {

	ip := peer.AddrV4
	if ip == nil {
		ip = peer.AddrV6
	}

	url := fmt.Sprintf("http://%s:%d/%s", ip, peer.Port, endpoint)

	resp, err := http.Get(url) //nolint:noctx
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusOK {
		return resp, nil
	}

	defer resp.Body.Close()
	return nil, fmt.Errorf("peer %s returned %d", peer.Host, resp.StatusCode)
}

// saveToFile copies r into a newly created file at out.
func saveToFile(r io.Reader, out string) error {

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = io.Copy(f, r)
	return err
}

func main() {

	urlFlag := flag.String("url", "", "URL to download — checks LAN by first-1MB hash first, falls back to internet")
	hashFlag := flag.String("hash", "", "Full SHA256 to look up across LAN peers")
	outFlag := flag.String("o", "", "Output filename (default: filename from peer, basename of URL, or first 12 chars of hash)")
	flag.Parse()

	if *urlFlag == "" && *hashFlag == "" {
		fmt.Fprintln(os.Stderr, "usage:")
		fmt.Fprintln(os.Stderr, "  client -url  <url>    [-o out]   # LAN-first download")
		fmt.Fprintln(os.Stderr, "  client -hash <sha256> [-o out]   # look up full hash on LAN")
		os.Exit(1)
	}

	log.Println("discovering LAN peers...")
	peers := discoverPeers(3 * time.Second)
	log.Printf("found %d peer(s)", len(peers))

	// ----------------------------------------------------------------
	// Mode 2: full hash lookup
	// ----------------------------------------------------------------
	if *hashFlag != "" {

		for _, peer := range peers {
			resp, err := tryPeer(peer, "has/"+*hashFlag)
			if err != nil {
				log.Printf("  %s: %v", peer.Host, err)
				continue
			}

			out := *outFlag
			if out == "" {
				out = filenameFromResponse(resp)
			}
			if out == "" {
				out = (*hashFlag)[:12]
			}

			log.Printf("  %s: hit — saving as %s", peer.Host, out)
			if err := saveToFile(resp.Body, out); err != nil {
				resp.Body.Close()
				log.Fatal(err)
			}
			resp.Body.Close()
			log.Println("saved to", out)
			return
		}

		fmt.Fprintln(os.Stderr, "hash not found on any LAN peer")
		os.Exit(1)
	}

	// ----------------------------------------------------------------
	// Mode 1: URL — fetch first 1 MB, hash it, check LAN, else fall back
	// ----------------------------------------------------------------

	// out is initialised from URL basename; peer Content-Disposition can
	// override it below if -o was not explicitly given.
	out := *outFlag
	if out == "" {
		out = path.Base(*urlFlag)
		if out == "." || out == "/" {
			out = "download"
		}
	}

	httpClient := &http.Client{Timeout: 60 * time.Second}

	// Fetch the first 1 MB via a Range request so we don't pull the whole
	// file just to compute the hash for the LAN check.
	req, err := http.NewRequest("GET", *urlFlag, nil)
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Range", "bytes=0-1048575")

	resp, err := httpClient.Do(req)
	if err != nil {
		log.Fatal("fetching first 1MB:", err)
	}
	defer resp.Body.Close()

	buf := make([]byte, 1024*1024)
	n, readErr := io.ReadFull(resp.Body, buf)

	if readErr != nil && readErr != io.ErrUnexpectedEOF {
		log.Fatal("reading first 1MB:", readErr)
	}

	chunk := buf[:n]
	serverSupportsRange := resp.StatusCode == http.StatusPartialContent
	fileSmall := readErr == io.ErrUnexpectedEOF // entire file fits in chunk

	h := sha256.Sum256(chunk)
	firstHash := hex.EncodeToString(h[:])
	log.Printf("first 1MB hash: %s", firstHash)

	// Check every LAN peer. The /hasfirst/ handler serves the full file
	// on a hit, so a 200 response body is the complete file.
	for _, peer := range peers {
		peerResp, err := tryPeer(peer, "hasfirst/"+firstHash)
		if err != nil {
			log.Printf("  %s: %v", peer.Host, err)
			continue
		}

		// Let the peer's Content-Disposition override the URL basename,
		// but only when the caller hasn't explicitly set -o.
		if name := filenameFromResponse(peerResp); name != "" && *outFlag == "" {
			out = name
		}

		log.Printf("  %s: hit — saving as %s", peer.Host, out)
		if err := saveToFile(peerResp.Body, out); err != nil {
			peerResp.Body.Close()
			log.Fatal(err)
		}
		peerResp.Body.Close()
		log.Println("saved to", out)
		return
	}

	log.Println("not found on LAN, falling back to internet...")

	// -- Case A: file is smaller than 1 MB — chunk is the complete file.
	if fileSmall {
		if err := os.WriteFile(out, chunk, 0644); err != nil {
			log.Fatal(err)
		}
		log.Println("saved to", out)
		return
	}

	// -- Case B: server supports Range — prepend chunk and resume the rest.
	if serverSupportsRange {
		req, err = http.NewRequest("GET", *urlFlag, nil)
		if err != nil {
			log.Fatal(err)
		}
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", n))

		resumeResp, err := httpClient.Do(req)
		if err != nil {
			log.Fatal("resuming download:", err)
		}
		defer resumeResp.Body.Close()

		f, err := os.Create(out)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()

		if _, err := f.Write(chunk); err != nil {
			log.Fatal(err)
		}
		if _, err := io.Copy(f, resumeResp.Body); err != nil {
			log.Fatal(err)
		}

		log.Println("saved to", out)
		return
	}

	// -- Case C: server doesn't support Range — full download from scratch.
	fullResp, err := http.Get(*urlFlag) //nolint:noctx
	if err != nil {
		log.Fatal("downloading:", err)
	}
	defer fullResp.Body.Close()

	if err := saveToFile(fullResp.Body, out); err != nil {
		log.Fatal(err)
	}
	log.Println("saved to", out)
}