// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/evidence/checkpoint.go
//  Description:  Signed checkpoints of the chain head. A checkpoint states
//                "at record N the chain head was H", signed with this install's
//                Ed25519 key. Copied off the machine (USB drive, another
//                device, and from milestone M7 the independent network
//                observer), checkpoints let a verifier prove the local log was
//                not rebuilt: a rewritten chain cannot reproduce an anchored
//                head, and forging a new checkpoint needs the sealed key.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"palamedes/internal/platform"
	"palamedes/internal/version"
)

// KeyFile is the sealed signing key's name inside the data directory.
const KeyFile = "evidence.key"

// Checkpoint is a signed statement of the chain head.
type Checkpoint struct {
	Product   string    `json:"product"`
	Host      string    `json:"host"`
	Seq       uint64    `json:"seq"`
	Head      string    `json:"head"`
	Time      time.Time `json:"time"`
	PublicKey string    `json:"public_key"` // base64 Ed25519 public key
	Signature string    `json:"signature"`  // base64 Ed25519 signature
}

// message is the exact byte string that is signed.
func (cp Checkpoint) message() []byte {
	return []byte(fmt.Sprintf("palamedes-checkpoint|v1|%s|%d|%s|%s",
		cp.Host, cp.Seq, cp.Head, cp.Time.UTC().Format(time.RFC3339Nano)))
}

// Signer holds this install's Ed25519 key.
type Signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	host string
}

// LoadSigner loads the sealed key from dir, creating one on first use. On
// Windows the key is sealed with DPAPI (see internal/platform).
func LoadSigner(dir string) (*Signer, error) {
	host, _ := os.Hostname()
	path := filepath.Join(dir, KeyFile)
	sealed, err := os.ReadFile(path)
	if err == nil {
		seed, err := platform.Unseal(sealed)
		if err != nil {
			return nil, fmt.Errorf("evidence: unseal signing key: %w", err)
		}
		if len(seed) != ed25519.SeedSize {
			return nil, errors.New("evidence: signing key has the wrong size")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		return &Signer{priv: priv, pub: priv.Public().(ed25519.PublicKey), host: host}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sealed, err = platform.Seal(priv.Seed())
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		return nil, err
	}
	return &Signer{priv: priv, pub: pub, host: host}, nil
}

// PublicKey returns the base64 public key, for pinning by a verifier.
func (s *Signer) PublicKey() string { return base64.StdEncoding.EncodeToString(s.pub) }

// Checkpoint signs the current head, appends a checkpoint record to the chain
// and keeps a local copy under dir/checkpoints. The returned checkpoint is
// what the user (or the observer) stores off the machine.
func (c *Chain) Checkpoint(s *Signer, dir string) (Checkpoint, error) {
	seq, head := c.Head()
	cp := Checkpoint{Product: version.Product, Host: s.host, Seq: seq, Head: head,
		Time: time.Now().UTC(), PublicKey: s.PublicKey()}
	cp.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, cp.message()))
	if _, err := c.Append(KindCheckpoint, fmt.Sprintf("seq-%d", seq), cp); err != nil {
		return cp, err
	}
	if err := WriteCheckpoint(filepath.Join(dir, "checkpoints", fmt.Sprintf("checkpoint-%06d.json", seq)), cp); err != nil {
		return cp, err
	}
	return cp, nil
}

// WriteCheckpoint saves a checkpoint as indented JSON.
func WriteCheckpoint(path string, cp Checkpoint) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// ReadCheckpoints loads every checkpoint-*.json file in dir, oldest first.
func ReadCheckpoints(dir string) ([]Checkpoint, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Checkpoint
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "checkpoint-") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var cp Checkpoint
		if err := json.Unmarshal(data, &cp); err != nil {
			return nil, fmt.Errorf("evidence: %s: %w", e.Name(), err)
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

// VerifySignature checks a checkpoint's signature, and that it was made with
// the pinned key when one is given.
func VerifySignature(cp Checkpoint, pinned string) error {
	if pinned != "" && cp.PublicKey != pinned {
		return errors.New("checkpoint was signed by a different key than the pinned one")
	}
	pub, err := base64.StdEncoding.DecodeString(cp.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("checkpoint public key is malformed")
	}
	sig, err := base64.StdEncoding.DecodeString(cp.Signature)
	if err != nil {
		return errors.New("checkpoint signature is malformed")
	}
	if !ed25519.Verify(pub, cp.message(), sig) {
		return errors.New("checkpoint signature is invalid")
	}
	return nil
}

// VerifyAnchored verifies the chain and then each checkpoint against it: the
// signature must be valid for the pinned key and the chain's record at the
// checkpoint's sequence number must carry exactly the anchored head.
func (c *Chain) VerifyAnchored(cps []Checkpoint, pinned string) Report {
	rep := c.Verify()
	if !rep.OK {
		return rep
	}
	// One pass over the log for all of them.
	at := make(map[uint64]string, len(cps))
	for _, cp := range cps {
		at[cp.Seq] = ""
	}
	_ = c.Each(func(r Record) {
		if _, ok := at[r.Seq]; ok {
			at[r.Seq] = r.Hash
		}
	})
	for _, cp := range cps {
		if err := VerifySignature(cp, pinned); err != nil {
			rep.OK, rep.BrokenAt, rep.Reason = false, cp.Seq, err.Error()
			return rep
		}
		hash := at[cp.Seq]
		if hash == "" {
			rep.OK, rep.BrokenAt, rep.Reason = false, cp.Seq, "anchored record is missing from the chain (chain truncated)"
			return rep
		}
		if hash != cp.Head {
			rep.OK, rep.BrokenAt, rep.Reason = false, cp.Seq, "chain head differs from the anchored checkpoint (chain rebuilt)"
			return rep
		}
		rep.Anchored++
	}
	return rep
}
