package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hashicorp/mdns"
	_ "github.com/mattn/go-sqlite3"
)

type Configuration struct {
	DDir []string
}

// Function to calculate the full hash of sha256file
func sha256Full(path string) (string, error) {

	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hash := sha256.New()

	_, err = io.Copy(hash, file)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

func sha256First1MB(path string) (string, error) {

	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	buffer := make([]byte, 1024*1024)

	n, err := file.Read(buffer)
	if err != nil && err != io.EOF {
		return "", err
	}

	hash := sha256.Sum256(buffer[:n])

	return hex.EncodeToString(hash[:]), nil
}

// Function to compute hash and store it in a database if not alreasy there
func processFile(db *sql.DB, path string, info os.FileInfo) error {

	modtime := info.ModTime().Unix()
	size := info.Size()

	var dbModtime int64
	var dbSize int64

	err := db.QueryRow(`
		SELECT modtime, size
		FROM files
		WHERE path = ?
	`, path).Scan(&dbModtime, &dbSize)

	needsHash := false

	if err == sql.ErrNoRows {
		needsHash = true
	} else if err != nil {
		return err
	} else if dbModtime != modtime || dbSize != size { // logic to check if file have been changed
		needsHash = true
	}

	if !needsHash {
		log.Println("unchanged:", path)
		return nil
	}

	log.Println("hashing:", path)

	fullHash, err := sha256Full(path)
	if err != nil {
		return err
	}

	firstHash, err := sha256First1MB(path)
	if err != nil {
		return err
	}
	// Insert into the database
	_, err = db.Exec(`
		INSERT OR REPLACE INTO files (
			path,
			modtime,
			size,
			full_sha256,
			first1mb_sha256
		)
		VALUES (?, ?, ?, ?, ?)
	`,
		path,
		modtime,
		size,
		fullHash,
		firstHash,
	)

	return err
}

// only implemented the file scanning inside a directory because recursively scanning a folder can result
// in many small files which are not required
func scanDirectory(db *sql.DB, root string) error {

	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}

	for _, entry := range entries {

		if entry.IsDir() {
			continue
		}

		fullPath := filepath.Join(root, entry.Name())

		info, err := entry.Info()
		if err != nil {
			log.Println(err)
			continue
		}

		err = processFile(db, fullPath, info)
		if err != nil {
			log.Println(err)
		}
	}

	return nil
}

func hasFirst1MB(db *sql.DB) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		hash := strings.TrimPrefix(r.URL.Path, "/hasfirst/")

		var path string

		err := db.QueryRow(`
			SELECT path
			FROM files
			WHERE first1mb_sha256 = ?
			LIMIT 1
		`, hash).Scan(&path)

		if err == sql.ErrNoRows {
			http.NotFound(w, r)
			return
		}

		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		http.ServeFile(w, r, path)
	}
}

func hasFile(db *sql.DB) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		hash := strings.TrimPrefix(r.URL.Path, "/has/")

		var path string

		err := db.QueryRow(`
			SELECT path
			FROM files
			WHERE full_sha256 = ? 
			LIMIT 1
		`, hash).Scan(&path)

		if err == sql.ErrNoRows {
			http.NotFound(w, r)
			return
		}

		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		filename := filepath.Base(path)
		w.Header().Set(
			"Content-Disposition",
			fmt.Sprintf(`attachment; filename=%q`, filename),
		)

		http.ServeFile(w, r, path)
	}
}

func startMDNS(port int) (*mdns.Server, error) {

	host, err := os.Hostname()
	if err != nil {
		return nil, err
	}

	service, err := mdns.NewMDNSService(
		host,
		"_ghost._tcp",
		"local.",
		"",
		port,
		nil,
		[]string{
			"type=fileserver",
			"proto=sha256",
			"version=1",
		},
	)
	if err != nil {
		return nil, err
	}

	server, err := mdns.NewServer(&mdns.Config{Zone: service})
	if err != nil {
		return nil, err
	}

	log.Println("mDNS registered")

	return server, nil
}

func main() {

	cf := flag.String("c", "conf.json", "the config file location")
	flag.Parse()
	confFile, err := os.Open(*cf)
	if err != nil {
		log.Fatal("conf.json not found")
	}
	defer confFile.Close()

	var conf Configuration

	err = json.NewDecoder(confFile).Decode(&conf)
	if err != nil {
		log.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		log.Fatal(err)
	}

	dbDir := filepath.Join(home, ".local", "ghost", "db")

	err = os.MkdirAll(dbDir, 0755)
	if err != nil {
		log.Fatal(err)
	}
	dbPath := filepath.Join(dbDir, "files.db")

	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	_, err = db.Exec(`
	CREATE TABLE IF NOT EXISTS files (
		path TEXT PRIMARY KEY,
		modtime INTEGER,
		size INTEGER,
		full_sha256 TEXT,
		first1mb_sha256 TEXT
	)
	`)
	if err != nil {
		log.Fatal(err)
	}

	_, err = db.Exec(`
	CREATE INDEX IF NOT EXISTS idx_hash
	ON files(full_sha256)
	`)
	if err != nil {
		log.Fatal(err)
	}
	_, err = db.Exec(`
	CREATE INDEX IF NOT EXISTS idx_first1mb
	ON files(first1mb_sha256)
	`)
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("/has/", hasFile(db))
	http.HandleFunc("/hasfirst/", hasFirst1MB(db))
	go func() {
		log.Println("http server on :14920")

		err := http.ListenAndServe(":14920", nil)
		if err != nil {
			log.Fatal(err)
		}
	}()
	mdnsServer, err := startMDNS(14920)
	if err != nil {
		log.Fatal(err)
	}
	defer mdnsServer.Shutdown()

	for {
		log.Println("scanning directory...")
		for _, e := range conf.DDir {
			err := scanDirectory(db, e)
			if err != nil {
				log.Println(err)
			}
		}
		time.Sleep(30 * time.Second)
	}
}
