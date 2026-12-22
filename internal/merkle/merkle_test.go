package merkle

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func makeLeaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i+1))
		h := sha256.New()
		h.Write([]byte{0x00})
		h.Write(buf[:])
		out[i] = h.Sum(nil)
	}
	return out
}

func TestInclusionAllSizesAndPositions(t *testing.T) {
	for n := 1; n <= 33; n++ {
		leaves := makeLeaves(n)
		root := RootOfLeaves(leaves)
		for m := 0; m < n; m++ {
			proof, err := InclusionProofFromLeaves(leaves, uint64(m))
			if err != nil {
				t.Fatalf("n=%d m=%d: %v", n, m, err)
			}
			if !VerifyInclusion(leaves[m], uint64(m), uint64(n), proof, root) {
				t.Fatalf("inclusion failed for n=%d m=%d", n, m)
			}
			// Flip one byte in leaf hash
			bad := append([]byte(nil), leaves[m]...)
			bad[0] ^= 0xff
			if VerifyInclusion(bad, uint64(m), uint64(n), proof, root) {
				t.Fatalf("tampered leaf passed for n=%d m=%d", n, m)
			}
			// Wrong position
			if n > 1 {
				wrongIdx := (m + 1) % n
				if VerifyInclusion(leaves[m], uint64(wrongIdx), uint64(n), proof, root) {
					t.Fatalf("wrong index passed for n=%d m=%d", n, m)
				}
			}
		}
	}
}

func TestConsistencyAllPairs(t *testing.T) {
	leaves := makeLeaves(20)
	for m := 1; m <= 20; m++ {
		r1 := RootOfLeaves(leaves[:m])
		for n := m; n <= 20; n++ {
			r2 := RootOfLeaves(leaves[:n])
			proof, err := ConsistencyProofFromLeaves(leaves, uint64(m), uint64(n))
			if err != nil {
				t.Fatalf("m=%d n=%d: %v", m, n, err)
			}
			if !VerifyConsistency(uint64(m), uint64(n), r1, r2, proof) {
				t.Fatalf("consistency failed for m=%d n=%d", m, n)
			}
			if m < n {
				badRoot := append([]byte(nil), r2...)
				badRoot[3] ^= 0x01
				if VerifyConsistency(uint64(m), uint64(n), r1, badRoot, proof) {
					t.Fatalf("tampered second root passed for m=%d n=%d", m, n)
				}
			}
		}
	}
}
