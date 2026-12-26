// Command gatehouse issues visitor passes and serves the day sheet to the gates.
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/proofstein/gatehouse/internal/audit"
	"github.com/proofstein/gatehouse/internal/config"
	"github.com/proofstein/gatehouse/internal/floor"
	"github.com/proofstein/gatehouse/internal/passes"
	"github.com/proofstein/gatehouse/internal/pin"
	"github.com/proofstein/gatehouse/internal/signing"
	"github.com/proofstein/gatehouse/internal/uplink"
)

func main() {
	configPath := flag.String("config", "configs/gatehouse.yaml", "path to the gatehouse config")
	flag.Usage = usage
	flag.Parse()

	if err := run(*configPath); err != nil {
		log.Printf("gatehouse: %v", err)
		os.Exit(1)
	}
}

func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	keys, err := signing.Generate()
	if err != nil {
		return err
	}

	link, err := uplink.New()
	if err != nil {
		return err
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("pass key: %w", err)
	}

	store, err := passes.Open(cfg.Store, key)
	if err != nil {
		return err
	}

	pass := []byte("visitor=K. Lindqvist host=facilities floor=3")
	reference := audit.Reference(pass)
	sealed, err := store.Put(reference, pass)
	if err != nil {
		return err
	}

	record, err := pin.Enrol("4711")
	if err != nil {
		return err
	}

	sheet := passes.SignSheet(keys, append([]byte(reference), sealed...))
	trail := audit.Tag(key, sheet)

	kiosk, err := passes.NewKioskSecret()
	if err != nil {
		return err
	}

	log.Printf("gatehouse ready: store=%s cipher=%s reference=%s sealed=%dB sheet_sig=%dB pin=%dB tag=%dB uplink=%dB code=%06d kiosk=%dB open=%v",
		cfg.Store, cfg.Cipher, reference[:16], len(sealed), len(sheet), len(record), len(trail),
		len(link.Offer()), passes.VisitorCode(), len(kiosk), floor.OpenAt(10))
	return nil
}
