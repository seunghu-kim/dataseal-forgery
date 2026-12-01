package bfvpack

import (
	"testing"

	"dsfgo/field"
	"dsfgo/matrix"
)

func randMat(f field.Field, r, c int, seed uint64) matrix.Mat {
	m := matrix.New(r, c)
	s := seed*2862933555777941757 + 3037000493
	for i := 0; i < r; i++ {
		for j := 0; j < c; j++ {
			s = s*6364136223846793005 + 1442695040888963407
			m.Set(i, j, (s>>11)%f.P())
		}
	}
	return m
}

func TestTiledMatmulCorrect(t *testing.T) {
	ctx := NewContext()
	f := ctx.Field()
	cases := []struct{ n, d, ell, tile int }{
		{8, 8, 8, 4},        // 2x2x2 tiling
		{130, 128, 128, 64}, // DataSeal with two checksum rows
		{128, 128, 128, 64}, // BFV-only
		{70, 100, 50, 64},   // rectangular, partial tiles
		{5, 5, 5, 64},       // single tile
	}
	for _, tc := range cases {
		a := randMat(f, tc.n, tc.d, 11)
		b := randMat(f, tc.d, tc.ell, 22)
		want := matrix.Mul(f, a, b)
		rots := TiledMatmulRotations(tc.d, tc.ell, tc.tile)
		k := ctx.KeyGen(Capability{Rotations: rots})
		l := NewTiledLayout(tc.n, tc.d, tc.n, tc.tile, tc.tile, false)
		prep := ctx.PrepareTiledMatmul(l, b, tc.ell)
		ec := k.ServerTiledMatmul(k.EncryptTiledLayout(a, l), prep)
		got := k.DecryptTiled(ec)
		if !got.Equal(want) {
			t.Fatalf("tiled matmul mismatch for %+v", tc)
		}
	}
}
