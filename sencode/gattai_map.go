package sencode

func init() {
	MergeMap = ResolveMergeMap(map[string]map[string]string{
		"GATTAI_MAP_1": GattaiMap1,
	})
}
