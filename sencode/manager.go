package sencode

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf16"
)

var MergeMap = map[string]string{}

func ResolveMergeMap(nested map[string]map[string]string) map[string]string {
	merged := make(map[string]string)
	for k, v := range nested {
		if strings.HasPrefix(k, "GATTAI_MAP_") && v != nil {
			for mk, mv := range v {
				merged[mk] = mv
			}
		}
	}
	return merged
}

type SEncodeManager struct {
	ConversionMap map[string]string
	ReverseMap    map[string]int
	JunkWords     []string
	InitialXor    int
	MagicSalt     int
	PoisonKey     int
	LogicSequence []int
	SecretKey     string
	IV            []byte
}

func NewSEncodeManager(secretKey string, iv []byte) *SEncodeManager {
	if secretKey == "" {
		secretKey = "default"
	}
	return &SEncodeManager{
		SecretKey:     secretKey,
		IV:            iv,
		ConversionMap: make(map[string]string),
		ReverseMap:    make(map[string]int),
	}
}

func (m *SEncodeManager) Initialize() error {
	if len(BaseWords) < 256 {
		return errors.New("BASE_WORDS不足")
	}

	seed := m.GetSeed(m.SecretKey)
	rng := m.CreateRng(seed)

	m.InitialXor = int(math.Floor(rng() * 256))
	m.MagicSalt = int(math.Floor(rng() * 256))
	m.PoisonKey = int(math.Floor(rng()*7)) + 1

	m.LogicSequence = make([]int, 16)
	for i := range 16 {
		m.LogicSequence[i] = int(math.Floor(rng() * 8))
	}

	words := make([]string, len(BaseWords))
	copy(words, BaseWords)

	m.executeShuffle(words, rng)
	m.buildMapping(words)
	return nil
}

func (m *SEncodeManager) executeShuffle(words []string, rng func() float64) {
	length := len(words)
	for range 2 {
		for i := length - 1; i > 0; i-- {
			offset := m.LogicSequence[i%len(m.LogicSequence)]
			j := int(math.Floor(rng() * float64(i+1)))

			if ((i ^ offset) % 2) == 0 {
				j = (j + offset) % (i + 1)
			}

			words[i], words[j] = words[j], words[i]

			if i%32 == 0 {
				charSum := 0
				for _, u := range utf16.Encode([]rune(words[i])) {
					charSum += int(u)
				}
				if (charSum & 0xFF) > 128 {
					rng()
				}
			}
		}
	}
}

func (m *SEncodeManager) buildMapping(words []string) {
	m.ConversionMap = make(map[string]string, 256)
	m.ReverseMap = make(map[string]int, 256)
	assignedIndices := make(map[int]bool, 256)
	currentIdx := m.LogicSequence[0]

	for i := range 256 {
		step := m.LogicSequence[i%16] + 1

		for assignedIndices[currentIdx%256] {
			currentIdx++
		}

		targetPos := currentIdx % 256
		hexKey := fmt.Sprintf("x%02x", targetPos&0xFF)

		m.ConversionMap[hexKey] = words[i]
		m.ReverseMap[words[i]] = targetPos
		assignedIndices[targetPos] = true

		currentIdx += step
	}

	m.JunkWords = make([]string, len(words)-256)
	copy(m.JunkWords, words[256:])
}

func (m *SEncodeManager) DynamicMorphTable(separatorCount int) error {
	morphKey := fmt.Sprintf("%s_morph_token_%d", m.SecretKey, separatorCount)
	morphSeed := m.GetSeed(morphKey)
	morphRng := m.CreateRng(morphSeed)

	freshWords := make([]string, len(BaseWords))
	copy(freshWords, BaseWords)

	m.executeShuffle(freshWords, morphRng)
	m.buildMapping(freshWords)
	return nil
}

func (m *SEncodeManager) GetSeed(key string) uint32 {
	var h uint32 = 0x811c9dc5
	for _, u := range utf16.Encode([]rune(key)) {
		h ^= uint32(u)
		h *= 0x01000193
	}
	return h
}

func (m *SEncodeManager) CreateRng(seed uint32) func() float64 {
	s := seed
	return func() float64 {
		s = s*1664525 + 1013904223
		return float64(s) / 4294967296.0
	}
}

func (m *SEncodeManager) GenerateSignature(data []byte) byte {
	sig := uint32(m.MagicSalt)
	for _, v := range data {
		sig = ((sig ^ uint32(v)) * 0x01000193) & 0xFF
	}
	return byte(sig)
}

func (m *SEncodeManager) ApplyLogic(val, xor, salt, step int) byte {
	mode := m.LogicSequence[step%len(m.LogicSequence)]
	switch mode {
	case 0:
		return byte((val ^ xor ^ salt) & 0xFF)
	case 1:
		return byte((val + xor + salt) & 0xFF)
	case 2:
		return byte(((val ^ salt) - xor) & 0xFF)
	case 3:
		return byte(((val - salt) ^ xor) & 0xFF)
	case 4:
		return byte((val ^ (xor + salt)) & 0xFF)
	case 5:
		return byte(((val ^ salt) ^ (step & 0xFF)) & 0xFF)
	default:
		return byte((val ^ xor) & 0xFF)
	}
}

func (m *SEncodeManager) ReverseLogic(val, xor, salt, step int) byte {
	mode := m.LogicSequence[step%len(m.LogicSequence)]
	switch mode {
	case 0:
		return byte((val ^ xor ^ salt) & 0xFF)
	case 1:
		return byte((val - xor - salt) & 0xFF)
	case 2:
		return byte(((val + xor) ^ salt) & 0xFF)
	case 3:
		return byte(((val ^ xor) + salt) & 0xFF)
	case 4:
		return byte((val ^ (xor + salt)) & 0xFF)
	case 5:
		return byte(((val ^ (step & 0xFF)) ^ salt) & 0xFF)
	default:
		return byte((val ^ xor) & 0xFF)
	}
}
