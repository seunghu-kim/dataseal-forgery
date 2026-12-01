package attacks

import "dsfgo/bfvpack"

type synthSession struct {
	generators []int
	chains     map[int][]int
}

// Attacks run serially, with one synthesis session per attack.
var active *synthSession

// BeginSynthesis sets the held rotation offsets for the next attack.
func BeginSynthesis(generators []int) {
	active = &synthSession{generators: append([]int{}, generators...), chains: map[int][]int{}}
}

// EndSynthesis closes the session and returns the recorded chains.
// It returns an empty map if no session is active.
func EndSynthesis() map[int][]int {
	if active == nil {
		return map[int][]int{}
	}
	c := active.chains
	active = nil
	return c
}

// synthRotate uses rotation synthesis when a session is active and direct
// rotation otherwise. It panics if synthesis fails.
func synthRotate(k bfvpack.Keys, c bfvpack.Cipher, target int) bfvpack.Cipher {
	if active == nil {
		return k.RotateCols(c, target)
	}
	out, chain, err := SynthesizedRotation(k, c, target, active.generators)
	if err != nil {
		panic(err)
	}
	active.chains[target] = append([]int{}, chain...)
	return out
}
