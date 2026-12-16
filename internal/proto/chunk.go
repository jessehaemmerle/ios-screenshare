package proto

import "errors"

// ChunkFinal marks the last chunk of a record.
const ChunkFinal byte = 0x01

// SplitRecord cuts a record into transport plaintexts of at most
// MaxChunkPlaintext bytes: flags | payload.
func SplitRecord(rec []byte) [][]byte {
	n := (len(rec) + MaxChunkPayload - 1) / MaxChunkPayload
	if n == 0 {
		n = 1
	}
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		start := i * MaxChunkPayload
		end := min(start+MaxChunkPayload, len(rec))
		c := make([]byte, 1, 1+end-start)
		if i == n-1 {
			c[0] = ChunkFinal
		}
		out = append(out, append(c, rec[start:end]...))
	}
	return out
}

// Reassembler joins chunks into records, bounded by a maximum record size.
type Reassembler struct {
	max int
	buf []byte
}

// NewReassembler returns a reassembler that rejects records over max bytes.
func NewReassembler(max int) *Reassembler { return &Reassembler{max: max} }

// Add consumes one chunk. It returns the record once the final chunk arrives.
// After an error the reassembler is reset; the session should be dropped.
func (r *Reassembler) Add(chunk []byte) (rec []byte, done bool, err error) {
	if len(chunk) == 0 || len(chunk) > MaxChunkPlaintext {
		r.buf = nil
		return nil, false, errors.New("proto: bad chunk size")
	}
	flags := chunk[0]
	if flags&^ChunkFinal != 0 {
		r.buf = nil
		return nil, false, errReserved
	}
	if len(r.buf)+len(chunk)-1 > r.max {
		r.buf = nil
		return nil, false, errors.New("proto: record too large")
	}
	r.buf = append(r.buf, chunk[1:]...)
	if flags&ChunkFinal == 0 {
		return nil, false, nil
	}
	rec, r.buf = r.buf, nil
	if len(rec) == 0 {
		return nil, false, errors.New("proto: empty record")
	}
	return rec, true, nil
}
