package merkle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sync"
)

// HashParent computes SHA-256(0x01 || left || right) per RFC 6962.
func HashParent(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// EmptyRoot returns SHA-256 of empty input per RFC 6962.
func EmptyRoot() []byte {
	h := sha256.Sum256(nil)
	return h[:]
}

// largestPowerOfTwoLessThan returns k = 2^floor(log2(n-1)) for n > 1.
func largestPowerOfTwoLessThan(n uint64) uint64 {
	if n <= 1 {
		return 0
	}
	return uint64(1) << (bits.Len64(n-1) - 1)
}

// RootOfLeaves computes the RFC 6962 Merkle Tree Hash over leaves[0:len(leaves)].
func RootOfLeaves(leaves [][]byte) []byte {
	n := uint64(len(leaves))
	if n == 0 {
		return EmptyRoot()
	}
	if n == 1 {
		out := make([]byte, len(leaves[0]))
		copy(out, leaves[0])
		return out
	}
	k := largestPowerOfTwoLessThan(n)
	left := RootOfLeaves(leaves[:k])
	right := RootOfLeaves(leaves[k:])
	return HashParent(left, right)
}

// InclusionProofFromLeaves returns the RFC 6962 audit path for leaf index m (0-based)
// in a tree of len(leaves) leaves.
func InclusionProofFromLeaves(leaves [][]byte, m uint64) ([][]byte, error) {
	n := uint64(len(leaves))
	if n == 0 || m >= n {
		return nil, fmt.Errorf("leaf index %d out of range for size %d", m, n)
	}
	return auditPath(m, leaves), nil
}

func auditPath(m uint64, leaves [][]byte) [][]byte {
	n := uint64(len(leaves))
	if n <= 1 {
		return nil
	}
	k := largestPowerOfTwoLessThan(n)
	if m < k {
		p := auditPath(m, leaves[:k])
		return append(p, RootOfLeaves(leaves[k:]))
	}
	p := auditPath(m-k, leaves[k:])
	return append(p, RootOfLeaves(leaves[:k]))
}

// VerifyInclusion verifies an RFC 6962 inclusion proof for leafHash at 0-based index m
// in a tree of size n against expectedRoot.
func VerifyInclusion(leafHash []byte, m, n uint64, proof [][]byte, expectedRoot []byte) bool {
	if n == 0 || m >= n || len(leafHash) != sha256.Size || len(expectedRoot) != sha256.Size {
		return false
	}
	if n == 1 {
		return len(proof) == 0 && bytes.Equal(leafHash, expectedRoot)
	}
	fn := m
	sn := n - 1
	r := make([]byte, sha256.Size)
	copy(r, leafHash)

	for _, p := range proof {
		if len(p) != sha256.Size || sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = HashParent(p, r)
			for fn != 0 && (fn&1) == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = HashParent(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, expectedRoot)
}

// ConsistencyProofFromLeaves generates an RFC 6962 consistency proof between
// tree size m and tree size n (0 < m <= n <= len(leaves)).
func ConsistencyProofFromLeaves(leaves [][]byte, m, n uint64) ([][]byte, error) {
	if m == 0 || m > n || n > uint64(len(leaves)) {
		return nil, fmt.Errorf("invalid consistency range m=%d n=%d total=%d", m, n, len(leaves))
	}
	if m == n {
		return nil, nil
	}
	return subproof(m, leaves[:n], true), nil
}

func subproof(m uint64, leaves [][]byte, b bool) [][]byte {
	n := uint64(len(leaves))
	if m == n {
		if b {
			return nil
		}
		return [][]byte{RootOfLeaves(leaves)}
	}
	k := largestPowerOfTwoLessThan(n)
	if m <= k {
		p := subproof(m, leaves[:k], b)
		return append(p, RootOfLeaves(leaves[k:]))
	}
	p := subproof(m-k, leaves[k:], false)
	return append(p, RootOfLeaves(leaves[:k]))
}

// VerifyConsistency verifies an RFC 6962 consistency proof showing tree size second
// (root secondRoot) is an append-only extension of tree size first (root firstRoot).
func VerifyConsistency(first, second uint64, firstRoot, secondRoot []byte, proof [][]byte) bool {
	if first == 0 || first > second || len(firstRoot) != sha256.Size || len(secondRoot) != sha256.Size {
		return false
	}
	if first == second {
		return len(proof) == 0 && bytes.Equal(firstRoot, secondRoot)
	}
	if len(proof) == 0 {
		return false
	}
	fn := first - 1
	sn := second - 1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}

	idx := 0
	var fr, sr []byte
	if fn == 0 {
		fr = append([]byte(nil), firstRoot...)
		sr = append([]byte(nil), firstRoot...)
	} else {
		fr = append([]byte(nil), proof[idx]...)
		sr = append([]byte(nil), proof[idx]...)
		idx++
	}

	for ; idx < len(proof); idx++ {
		p := proof[idx]
		if len(p) != sha256.Size || sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = HashParent(p, fr)
			sr = HashParent(p, sr)
			for fn != 0 && (fn&1) == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = HashParent(sr, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(fr, firstRoot) && bytes.Equal(sr, secondRoot)
}

// Tree maintains an append-only in-memory list of leaf hashes.
type Tree struct {
	mu     sync.RWMutex
	leaves [][]byte
}

func NewTree() *Tree {
	return &Tree{}
}

// Append adds a leaf hash and returns its 1-based log index.
func (t *Tree) Append(leafHash []byte) (uint64, error) {
	if len(leafHash) != sha256.Size {
		return 0, errors.New("leaf hash must be 32 bytes")
	}
	cp := make([]byte, sha256.Size)
	copy(cp, leafHash)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.leaves = append(t.leaves, cp)
	return uint64(len(t.leaves)), nil
}

// SetLeaves replaces the tree's leaves (used during startup rebuild from RaftKV).
func (t *Tree) SetLeaves(leaves [][]byte) error {
	cp := make([][]byte, len(leaves))
	for i, l := range leaves {
		if len(l) != sha256.Size {
			return fmt.Errorf("leaf %d has length %d, want 32", i, len(l))
		}
		b := make([]byte, sha256.Size)
		copy(b, l)
		cp[i] = b
	}
	t.mu.Lock()
	t.leaves = cp
	t.mu.Unlock()
	return nil
}

func (t *Tree) Size() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return uint64(len(t.leaves))
}

func (t *Tree) RootAt(size uint64) (string, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if size > uint64(len(t.leaves)) {
		return "", fmt.Errorf("requested root at %d > tree size %d", size, len(t.leaves))
	}
	return hex.EncodeToString(RootOfLeaves(t.leaves[:size])), nil
}

// InclusionProofHex returns hex-encoded sibling hashes for 1-based event idx in tree size.
func (t *Tree) InclusionProofHex(idx1Based, treeSize uint64) ([]string, error) {
	if idx1Based == 0 {
		return nil, errors.New("1-based index must be >= 1")
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if treeSize > uint64(len(t.leaves)) {
		return nil, fmt.Errorf("tree size %d > current %d", treeSize, len(t.leaves))
	}
	raw, err := InclusionProofFromLeaves(t.leaves[:treeSize], idx1Based-1)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(raw))
	for i, p := range raw {
		out[i] = hex.EncodeToString(p)
	}
	return out, nil
}

// ConsistencyProofHex returns hex-encoded consistency proof between first and second.
func (t *Tree) ConsistencyProofHex(first, second uint64) ([]string, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	raw, err := ConsistencyProofFromLeaves(t.leaves, first, second)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(raw))
	for i, p := range raw {
		out[i] = hex.EncodeToString(p)
	}
	return out, nil
}
