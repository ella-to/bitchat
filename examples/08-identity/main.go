// Identities: one 32-byte seed -> ML-DSA-65 signing key + ML-KEM-768 key.
//
//	go run ./examples/08-identity
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
)

func main() {
	// Create (or load) and persist: the file holds just the hex seed.
	path := filepath.Join(os.TempDir(), "bitchat-example.id")
	id, err := identity.LoadOrCreate(path)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("peer id     ", id.PeerID())
	fmt.Println("fingerprint ", id.Public().FingerprintHex())
	fmt.Println("ML-KEM key  ", len(id.Public().KEMKey()), "bytes")
	fmt.Println("ML-DSA key  ", len(id.Public().SigningKey()), "bytes")

	// Same seed, same identity (store the seed in the Keychain/Keystore on mobile).
	again, _ := identity.FromSeed(id.Seed())
	fmt.Println("restored    ", again.PeerID() == id.PeerID())

	// Sign and verify arbitrary data (FIPS 204 context strings separate uses).
	sig, _ := id.Sign("my-app/v1/vote", []byte("yes"))
	fmt.Println("signature   ", len(sig), "bytes")
	fmt.Println("verify      ", id.Public().Verify("my-app/v1/vote", []byte("yes"), sig) == nil)
	fmt.Println("wrong ctx   ", id.Public().Verify("my-app/v1/other", []byte("yes"), sig) == nil)

	// Signed packets survive relaying (TTL is excluded from the signature).
	pkt := &protocol.Packet{Type: protocol.TypeMessage, TTL: 7, Sender: id.PeerID(), Payload: []byte("hi")}
	id.SignPacket(pkt)
	frame, _ := pkt.Marshal()
	relayed, _ := protocol.Decode(protocol.WithTTL(frame, 3))
	fmt.Println("relayed ok  ", id.Public().VerifyPacket(relayed) == nil)

	// Key encapsulation: anyone with the public key can share a secret with you.
	pub, _ := identity.NewPublicIdentity(id.Public().KEMKey(), id.Public().SigningKey())
	secret, ciphertext := pub.Encapsulate()
	mine, _ := id.Decapsulate(ciphertext)
	fmt.Println("kem secret  ", hex.EncodeToString(secret[:8])+"…", bytes.Equal(secret, mine))
}
