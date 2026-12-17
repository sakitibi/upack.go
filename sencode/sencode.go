package sencode

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const DefaultSeparator = math.MaxInt32

func rotateLeft8(b byte, rot int) byte {
	shift := rot % 8
	if shift == 0 {
		return b
	}
	return byte((int(b)<<shift | int(b)>>(8-shift)) & 0xFF)
}

func rotateRight8(b byte, rot int) byte {
	shift := rot % 8
	if shift == 0 {
		return b
	}
	return byte((int(b)>>shift | int(b)<<(8-shift)) & 0xFF)
}

// 鍵ペア生成ヘルパー（ECDH P-256）
func GenerateKeyPair() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

func buildWordIndexMap() map[string][]int {
	m := make(map[string][]int, len(BaseWords))
	for i, w := range BaseWords {
		m[w] = append(m[w], i)
	}
	return m
}

func getMaxMergeGroupSize() int {
	maxLen := 2
	splitRe := regexp.MustCompile(`\s*\+\s*`)
	for k := range MergeMap {
		parts := splitRe.Split(strings.TrimSpace(k), -1)
		maxLen = max(maxLen, len(parts))
	}
	return maxLen
}

func findMergedWord(indexLists [][]int, depth int, current []int) (string, bool) {
	if depth == len(indexLists) {
		parts := make([]string, len(current))
		for i, idx := range current {
			parts[i] = strconv.Itoa(idx)
		}
		key := strings.Join(parts, " + ")
		val, ok := MergeMap[key]
		return val, ok
	}

	for _, idx := range indexLists[depth] {
		current = append(current, idx)
		if val, ok := findMergedWord(indexLists, depth+1, current); ok {
			return val, true
		}
		current = current[:len(current)-1]
	}
	return "", false
}

func mergeTokens(tokens []string) string {
	if len(MergeMap) == 0 {
		return strings.Join(tokens, "")
	}

	wordIndices := buildWordIndexMap()
	maxGroupSize := getMaxMergeGroupSize()

	var result strings.Builder
	i := 0
	for i < len(tokens) {
		matched := false
		maxPossible := min(maxGroupSize, len(tokens)-i)

		for groupLen := maxPossible; groupLen >= 2; groupLen-- {
			indexLists := make([][]int, 0, groupLen)
			allFound := true
			for offset := range groupLen {
				list, ok := wordIndices[tokens[i+offset]]
				if !ok || len(list) == 0 {
					allFound = false
					break
				}
				indexLists = append(indexLists, list)
			}
			if !allFound {
				continue
			}

			if mergedWord, ok := findMergedWord(indexLists, 0, make([]int, 0, groupLen)); ok {
				result.WriteString(mergedWord)
				i += groupLen
				matched = true
				break
			}
		}

		if !matched {
			result.WriteString(tokens[i])
			i++
		}
	}
	return result.String()
}

func unmergeTextToTokens(text string) []string {
	mergedToWords := make(map[string][]string)
	splitRe := regexp.MustCompile(`\s*\+\s*`)

	for k, mergedWord := range MergeMap {
		if mergedWord == "" {
			continue
		}
		rawParts := splitRe.Split(strings.TrimSpace(k), -1)
		if len(rawParts) < 2 {
			continue
		}

		words := make([]string, 0, len(rawParts))
		allValid := true
		for _, p := range rawParts {
			idx, err := strconv.Atoi(p)
			if err != nil || idx < 0 || idx >= len(BaseWords) {
				allValid = false
				break
			}
			words = append(words, BaseWords[idx])
		}
		if allValid {
			mergedToWords[mergedWord] = words
		}
	}

	seen := make(map[string]bool)
	candidates := make([]string, 0, len(mergedToWords)+len(BaseWords))
	for k := range mergedToWords {
		if !seen[k] {
			seen[k] = true
			candidates = append(candidates, k)
		}
	}
	for _, w := range BaseWords {
		if w != "" && !seen[w] {
			seen[w] = true
			candidates = append(candidates, w)
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		li := utf8.RuneCountInString(candidates[i])
		lj := utf8.RuneCountInString(candidates[j])
		if li != lj {
			return li > lj
		}
		return len(candidates[i]) > len(candidates[j])
	})

	if len(candidates) == 0 {
		return []string{}
	}

	escapedKeys := make([]string, len(candidates))
	for i, c := range candidates {
		escapedKeys[i] = regexp.QuoteMeta(c)
	}
	re := regexp.MustCompile(strings.Join(escapedKeys, "|"))
	rawMatches := re.FindAllString(text, -1)

	restored := make([]string, 0, len(rawMatches))
	for _, m := range rawMatches {
		if expanded, ok := mergedToWords[m]; ok {
			restored = append(restored, expanded...)
		} else {
			restored = append(restored, m)
		}
	}
	return restored
}

func buildJunkSet(junkWords []string) map[string]bool {
	junkSet := make(map[string]bool, len(junkWords))
	for _, jw := range junkWords {
		junkSet[jw] = true
	}
	return junkSet
}

func morphBodyTable(bodyManager *SEncodeManager, separator int) (map[string]bool, error) {
	if err := bodyManager.DynamicMorphTable(separator); err != nil {
		return nil, err
	}
	return buildJunkSet(bodyManager.JunkWords), nil
}

// ==========================================
// エンコード / デコード処理
// ==========================================

func deriveSharedSecret(priv *ecdh.PrivateKey, pub *ecdh.PublicKey) (string, error) {
	secret, err := priv.ECDH(pub)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%064x", secret), nil
}

func EncodeSEncode(input any, recipientPubKey *ecdh.PublicKey, separator int) (string, error) {
	if separator <= 0 {
		separator = DefaultSeparator
	}

	var rawData []byte
	switch v := input.(type) {
	case string:
		rawData = []byte(v)
	case []byte:
		rawData = v
	default:
		return "", fmt.Errorf("invalid input type")
	}

	if len(rawData) == 0 {
		return "", nil
	}

	ephemeralPriv, err := GenerateKeyPair()
	if err != nil {
		return "", err
	}
	sharedKeyHex, err := deriveSharedSecret(ephemeralPriv, recipientPubKey)
	if err != nil {
		return "", err
	}

	exportedPubKey := ephemeralPriv.PublicKey().Bytes()

	headerPayload := make([]byte, 1+len(exportedPubKey))
	headerPayload[0] = byte(len(exportedPubKey))
	copy(headerPayload[1:], exportedPubKey)

	headerManager := NewSEncodeManager("ephemeral_header_key", nil)
	if err := headerManager.Initialize(); err != nil {
		return "", err
	}

	tokens := make([]string, 0, 66+len(rawData)*2)
	tokenCount := 0

	for _, b := range headerPayload {
		hexKey := fmt.Sprintf("x%02x", b)
		tokens = append(tokens, headerManager.ConversionMap[hexKey])
		tokenCount++
	}

	bodyManager := NewSEncodeManager(sharedKeyHex, nil)
	if err := bodyManager.Initialize(); err != nil {
		return "", err
	}

	sigByte := bodyManager.GenerateSignature(rawData)

	dataWithSig := make([]byte, len(rawData)+1)
	copy(dataWithSig, rawData)
	dataWithSig[len(rawData)] = sigByte

	phantomRng := bodyManager.CreateRng(uint32(bodyManager.InitialXor ^ bodyManager.MagicSalt))
	currentXor := bodyManager.InitialXor
	rollingOffset := bodyManager.MagicSalt

	nextPhantomStep := int(phantomRng()*16) + 5
	totalProcessedSteps := 0
	hasMorphed := false

	for _, rawByte := range dataWithSig {
		if !hasMorphed && tokenCount >= separator {
			if err := bodyManager.DynamicMorphTable(separator); err != nil {
				return "", err
			}
			hasMorphed = true
		}

		if len(bodyManager.JunkWords) > 0 && phantomRng() < 0.25 {
			junkIdx := int(phantomRng() * float64(len(bodyManager.JunkWords)))
			tokens = append(tokens, bodyManager.JunkWords[junkIdx])
			tokenCount++
		}

		for totalProcessedSteps >= nextPhantomStep {
			if !hasMorphed && tokenCount >= separator {
				if err := bodyManager.DynamicMorphTable(separator); err != nil {
					return "", err
				}
				hasMorphed = true
			}
			phantomVal := (currentXor ^ rollingOffset ^ totalProcessedSteps) & 0xFF
			hexKey := fmt.Sprintf("x%02x", phantomVal&0xFF)
			tokens = append(tokens, bodyManager.ConversionMap[hexKey])
			tokenCount++

			currentXor = (currentXor + phantomVal) & 0xFF
			nextPhantomStep += int(phantomRng()*16) + 5
			totalProcessedSteps++
		}

		b := int(rawByte)
		rot := (bodyManager.PoisonKey + totalProcessedSteps) % 8

		rotated := rotateLeft8(rawByte, rot)
		obfuscated := bodyManager.ApplyLogic(int(rotated), currentXor, rollingOffset, totalProcessedSteps)

		hexKey := fmt.Sprintf("x%02x", obfuscated&0xFF)
		tokens = append(tokens, bodyManager.ConversionMap[hexKey])
		tokenCount++

		currentXor = (currentXor + int(obfuscated) + totalProcessedSteps) & 0xFF
		rollingOffset = (rollingOffset ^ b) & 0xFF
		totalProcessedSteps++
	}

	return mergeTokens(tokens), nil
}

func DecodeSEncode(text string, recipientPrivKey *ecdh.PrivateKey, textoutput bool, separator int) (any, error) {
	if separator <= 0 {
		separator = DefaultSeparator
	}

	matches := unmergeTextToTokens(text)

	estimatedLen := int(float64(len(matches)) * 0.7)
	generateFakeBuffer := func(length int) []byte {
		length = max(length, 32)
		fake := make([]byte, length)
		_, _ = rand.Read(fake)
		return fake
	}

	if len(matches) < 66 {
		return generateFakeBuffer(estimatedLen), nil
	}

	headerManager := NewSEncodeManager("ephemeral_header_key", nil)
	if err := headerManager.Initialize(); err != nil {
		return nil, err
	}

	pubKeyLenWord := matches[0]
	pubKeyLen, ok := headerManager.ReverseMap[pubKeyLenWord]
	if !ok || pubKeyLen != 65 {
		return generateFakeBuffer(estimatedLen), nil
	}

	pubKeyBytes := make([]byte, pubKeyLen)
	for i := range pubKeyLen {
		val, ok := headerManager.ReverseMap[matches[1+i]]
		if !ok {
			return generateFakeBuffer(estimatedLen), nil
		}
		pubKeyBytes[i] = byte(val)
	}

	ephemeralPubKey, err := ecdh.P256().NewPublicKey(pubKeyBytes)
	if err != nil {
		return generateFakeBuffer(estimatedLen), nil
	}

	sharedKeyHex, err := deriveSharedSecret(recipientPrivKey, ephemeralPubKey)
	if err != nil {
		return generateFakeBuffer(estimatedLen), nil
	}

	bodyManager := NewSEncodeManager(sharedKeyHex, nil)
	if err := bodyManager.Initialize(); err != nil {
		return nil, err
	}

	junkSet := buildJunkSet(bodyManager.JunkWords)

	phantomRng := bodyManager.CreateRng(uint32(bodyManager.InitialXor ^ bodyManager.MagicSalt))
	currentXor := bodyManager.InitialXor
	rollingOffset := bodyManager.MagicSalt

	nextPhantomStep := int(phantomRng()*16) + 5
	totalProcessedSteps := 0

	mIdx := 1 + pubKeyLen
	tokenCount := 1 + pubKeyLen
	hasMorphed := false

	var resultBytes []byte

	if tokenCount >= separator {
		junkSet, err = morphBodyTable(bodyManager, separator)
		if err != nil {
			return nil, err
		}
		hasMorphed = true
	}

	for mIdx < len(matches) {
		if !hasMorphed && tokenCount >= separator {
			junkSet, err = morphBodyTable(bodyManager, separator)
			if err != nil {
				return nil, err
			}
			hasMorphed = true
		}

		if phantomRng() < 0.25 {
			phantomRng()
			if mIdx < len(matches) && junkSet[matches[mIdx]] {
				tokenCount++
				mIdx++
			}
		}

		for totalProcessedSteps >= nextPhantomStep && mIdx < len(matches) {
			if !hasMorphed && tokenCount >= separator {
				junkSet, err = morphBodyTable(bodyManager, separator)
				if err != nil {
					return nil, err
				}
				hasMorphed = true
			}

			token := matches[mIdx]
			if junkSet[token] {
				tokenCount++
				mIdx++
				continue
			}

			if obfuscated, ok := bodyManager.ReverseMap[token]; ok {
				currentXor = (currentXor + obfuscated) & 0xFF
				nextPhantomStep += int(phantomRng()*16) + 5
				totalProcessedSteps++
				tokenCount++
				mIdx++
			} else {
				return generateFakeBuffer(estimatedLen), nil
			}
		}

		if mIdx < len(matches) {
			token := matches[mIdx]
			if junkSet[token] {
				tokenCount++
				mIdx++
				continue
			}

			if obfuscated, ok := bodyManager.ReverseMap[token]; ok {
				rotated := bodyManager.ReverseLogic(obfuscated, currentXor, rollingOffset, totalProcessedSteps)
				rot := (bodyManager.PoisonKey + totalProcessedSteps) % 8

				originalByte := rotateRight8(byte(rotated), rot)

				resultBytes = append(resultBytes, originalByte)

				currentXor = (currentXor + obfuscated + totalProcessedSteps) & 0xFF
				rollingOffset = (rollingOffset ^ int(originalByte)) & 0xFF
				totalProcessedSteps++
				tokenCount++
				mIdx++
			} else {
				return generateFakeBuffer(estimatedLen), nil
			}
		}
	}

	if len(resultBytes) < 1 {
		return generateFakeBuffer(1), nil
	}

	totalLen := len(resultBytes)
	dataOnly := resultBytes[:totalLen-1]
	receivedSigByte := resultBytes[totalLen-1]
	calculatedSig := bodyManager.GenerateSignature(dataOnly)

	if calculatedSig != receivedSigByte {
		return generateFakeBuffer(len(dataOnly)), nil
	}

	if textoutput {
		return string(dataOnly), nil
	}
	return dataOnly, nil
}
