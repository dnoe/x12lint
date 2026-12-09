package conformance

import "net/http"

type demoCase struct {
	Name       string
	InputFile  string
	GoldenFile string
	WantStatus int
	WantCode   string
}

type hipaaCase struct {
	Name       string
	Endpoint   string // "/v1/parse", "/v1/ack", "/v1/generate"
	InputFile  string
	WantStatus int
	WantCode   string
}

type ackCase struct {
	Name       string
	Query      string
	InputFile  string
	GoldenFile string
	WantStatus int
	WantCode   string
}

type parseCase struct {
	Name       string
	Query      string
	InputFile  string
	GoldenFile string
	WantUnits  int64
}

type generateCase struct {
	Name       string
	InputFile  string
	GoldenFile string
	WantUnits  int64
}

type roundtripCase struct {
	Set        string
	GenName    string
	GoldenFile string
}

type negativeCase struct {
	Name       string
	Method     string
	Path       string
	Headers    map[string]string
	InputFile  string
	WantStatus int
	WantCode   string
	SkipIfPlan string
	VerifyBody func(raw []byte) error
}

var demoCases = []demoCase{
	{
		Name:       "public/demo_856_broken",
		InputFile:  "public/demo_856_broken.x12",
		GoldenFile: "public/demo_856_broken.golden.json",
		WantStatus: http.StatusOK,
	},
	{
		Name:       "public/demo_856_clean",
		InputFile:  "public/demo_856_clean.x12",
		GoldenFile: "public/demo_856_clean.golden.json",
		WantStatus: http.StatusOK,
	},
	{
		Name:       "public/demo_810_clean",
		InputFile:  "public/demo_810_clean.x12",
		GoldenFile: "public/demo_810_clean.golden.json",
		WantStatus: http.StatusOK,
	},
	{
		Name:       "public/demo_837_hipaa",
		InputFile:  "public/demo_837_hipaa.x12",
		GoldenFile: "public/demo_837_hipaa.golden.json",
		WantStatus: http.StatusUnprocessableEntity,
	},
	{
		Name:       "public/demo_malformed",
		InputFile:  "public/demo_malformed.x12",
		WantStatus: http.StatusBadRequest,
	},
}

var hipaaCases = []hipaaCase{
	{Name: "hipaa/parse_837_005010x222a1", Endpoint: "/v1/parse", InputFile: "hipaa/837_005010x222a1.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/parse_835_005010x221a1", Endpoint: "/v1/parse", InputFile: "hipaa/835_005010x221a1.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/parse_270_005010x279a1", Endpoint: "/v1/parse", InputFile: "hipaa/270_005010x279a1.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/parse_275_attachment", Endpoint: "/v1/parse", InputFile: "hipaa/275_attachment.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/parse_834_enrollment", Endpoint: "/v1/parse", InputFile: "hipaa/834_enrollment.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/parse_820_hipaa_hp", Endpoint: "/v1/parse", InputFile: "hipaa/820_hipaa_hp.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/parse_837_leading_space", Endpoint: "/v1/parse", InputFile: "hipaa/837_leading_space_obfuscated.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/ack_837_blocked", Endpoint: "/v1/ack", InputFile: "hipaa/837_005010x222a1.x12", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/generate_837_blocked", Endpoint: "/v1/generate", InputFile: "negative/generate_hipaa_blocked.json", WantStatus: 422, WantCode: "ERR_HIPAA_PROHIBITED"},
	{Name: "hipaa/parse_820_commercial_ra_not_hipaa", Endpoint: "/v1/parse", InputFile: "hipaa/820_commercial_ra.x12", WantStatus: 422, WantCode: "ERR_UNSUPPORTED_SET"},
}

var ackCases = []ackCase{
	{Name: "ack/997_clean_850", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_clean_850.x12", GoldenFile: "ack/997_clean_850.golden.x12", WantStatus: 200},
	{Name: "ack/999_clean_005010_850", Query: "ack=999&isa13=000000777&gs06=777&st02=1", InputFile: "ack/999_clean_005010_850.x12", GoldenFile: "ack/999_clean_005010_850.golden.x12", WantStatus: 200},
	{Name: "ack/997_broken_856_syntax_only", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_broken_856_syntax_only.x12", GoldenFile: "ack/997_broken_856_syntax_only.golden.x12", WantStatus: 200},
	{Name: "ack/997_broken_856_business_in_ack", Query: "ack=997&business_in_ack=true&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_broken_856_business_in_ack.x12", GoldenFile: "ack/997_broken_856_business_in_ack.golden.x12", WantStatus: 200},
	{Name: "ack/997_multi_group_isolated", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_multi_group_isolated.x12", GoldenFile: "ack/997_multi_group_isolated.golden.x12", WantStatus: 200},
	{Name: "ack/997_duplicate_gs06", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_duplicate_gs06.x12", GoldenFile: "ack/997_duplicate_gs06.golden.x12", WantStatus: 200},
	{Name: "ack/997_duplicate_st02", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_duplicate_st02.x12", GoldenFile: "ack/997_duplicate_st02.golden.x12", WantStatus: 200},
	{Name: "ack/997_schema_errors_ak3_ak4", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_schema_errors_ak3_ak4.x12", GoldenFile: "ack/997_schema_errors_ak3_ak4.golden.x12", WantStatus: 200},
	{Name: "ack/ta1_isa_iea_mismatch", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/ta1_isa_iea_mismatch.x12", GoldenFile: "ack/ta1_isa_iea_mismatch.golden.x12", WantStatus: 200},
	{Name: "ack/997_badval_delimiter_sanitize", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "ack/997_badval_delimiter_sanitize.x12", GoldenFile: "ack/997_badval_delimiter_sanitize.golden.x12", WantStatus: 200},
	{Name: "ack/999_on_004010_rejected", Query: "ack=999", InputFile: "ack/997_clean_850.x12", WantStatus: 422, WantCode: "ERR_ACK_VERSION_MISMATCH"},
}

var parseCases = []parseCase{
	{Name: "parse/850_004010_basic", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "parse/850_004010_basic.x12", GoldenFile: "parse/850_004010_basic.golden.json", WantUnits: 1},
	{Name: "parse/850_005010_line_scopes_amt", Query: "ack=999&isa13=000000777&gs06=777&st02=1", InputFile: "parse/850_005010_line_scopes_amt.x12", GoldenFile: "parse/850_005010_line_scopes_amt.golden.json", WantUnits: 1},
	{Name: "parse/855_004010_ack_lines", InputFile: "parse/855_004010_ack_lines.x12", GoldenFile: "parse/855_004010_ack_lines.golden.json", WantUnits: 1},
	{Name: "parse/856_004010_sotpi_clean", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "parse/856_004010_sotpi_clean.x12", GoldenFile: "parse/856_004010_sotpi_clean.golden.json", WantUnits: 1},
	{Name: "parse/856_004010_sopi_clean", InputFile: "parse/856_004010_sopi_clean.x12", GoldenFile: "parse/856_004010_sopi_clean.golden.json", WantUnits: 1},
	{Name: "parse/856_004010_stopi_consolidated", InputFile: "parse/856_004010_stopi_consolidated.x12", GoldenFile: "parse/856_004010_stopi_consolidated.golden.json", WantUnits: 1},
	{Name: "parse/856_004010_soip_item_pack", InputFile: "parse/856_004010_soip_item_pack.x12", GoldenFile: "parse/856_004010_soip_item_pack.golden.json", WantUnits: 1},
	{Name: "parse/856_004010_broken_chargebacks", Query: "ack=997&business_in_ack=true&isa13=000000777&gs06=777&st02=1", InputFile: "parse/856_004010_broken_chargebacks.x12", GoldenFile: "parse/856_004010_broken_chargebacks.golden.json", WantUnits: 1},
	{Name: "parse/810_004010_reconciled_sac_txi", InputFile: "parse/810_004010_reconciled_sac_txi.x12", GoldenFile: "parse/810_004010_reconciled_sac_txi.golden.json", WantUnits: 1},
	{Name: "parse/810_004010_tds_imbalance_warn", InputFile: "parse/810_004010_tds_imbalance_warn.x12", GoldenFile: "parse/810_004010_tds_imbalance_warn.golden.json", WantUnits: 1},
	{Name: "parse/940_004010_warehouse_order", InputFile: "parse/940_004010_warehouse_order.x12", GoldenFile: "parse/940_004010_warehouse_order.golden.json", WantUnits: 1},
	{Name: "parse/945_004010_warehouse_advice_man_scope", InputFile: "parse/945_004010_warehouse_advice_man_scope.x12", GoldenFile: "parse/945_004010_warehouse_advice_man_scope.golden.json", WantUnits: 1},
	{Name: "parse/204_004010_load_tender_multistop", InputFile: "parse/204_004010_load_tender_multistop.x12", GoldenFile: "parse/204_004010_load_tender_multistop.golden.json", WantUnits: 1},
	{Name: "parse/214_004010_carrier_status", InputFile: "parse/214_004010_carrier_status.x12", GoldenFile: "parse/214_004010_carrier_status.golden.json", WantUnits: 1},
	{Name: "parse/envelope_custom_delimiters_pipe_lf", InputFile: "parse/envelope_custom_delimiters_pipe_lf.x12", GoldenFile: "parse/envelope_custom_delimiters_pipe_lf.golden.json", WantUnits: 1},
	{Name: "parse/envelope_shifted_isa_bom", InputFile: "parse/envelope_shifted_isa_bom.x12", GoldenFile: "parse/envelope_shifted_isa_bom.golden.json", WantUnits: 1},
	{Name: "parse/envelope_multi_interchange_multi_set", Query: "ack=997&isa13=000000777&gs06=777&st02=1", InputFile: "parse/envelope_multi_interchange_multi_set.x12", GoldenFile: "parse/envelope_multi_interchange_multi_set.golden.json", WantUnits: 2},
}

var generateCases = []generateCase{
	{Name: "generate/850_004010", InputFile: "generate/850_004010.json", GoldenFile: "generate/850_004010.golden.x12", WantUnits: 1},
	{Name: "generate/850_005010_custom_delims", InputFile: "generate/850_005010_custom_delims.json", GoldenFile: "generate/850_005010_custom_delims.golden.x12", WantUnits: 1},
	{Name: "generate/855_004010", InputFile: "generate/855_004010.json", GoldenFile: "generate/855_004010.golden.x12", WantUnits: 1},
	{Name: "generate/856_004010_sotpi", InputFile: "generate/856_004010_sotpi.json", GoldenFile: "generate/856_004010_sotpi.golden.x12", WantUnits: 1},
	{Name: "generate/856_004010_sopi", InputFile: "generate/856_004010_sopi.json", GoldenFile: "generate/856_004010_sopi.golden.x12", WantUnits: 1},
	{Name: "generate/810_004010", InputFile: "generate/810_004010.json", GoldenFile: "generate/810_004010.golden.x12", WantUnits: 1},
	{Name: "generate/940_004010", InputFile: "generate/940_004010.json", GoldenFile: "generate/940_004010.golden.x12", WantUnits: 1},
	{Name: "generate/945_004010", InputFile: "generate/945_004010.json", GoldenFile: "generate/945_004010.golden.x12", WantUnits: 1},
	{Name: "generate/204_004010", InputFile: "generate/204_004010.json", GoldenFile: "generate/204_004010.golden.x12", WantUnits: 1},
	{Name: "generate/214_004010", InputFile: "generate/214_004010.json", GoldenFile: "generate/214_004010.golden.x12", WantUnits: 1},
}

var roundtripCases = []roundtripCase{
	{Set: "850", GenName: "generate/850_004010", GoldenFile: "roundtrip/850.golden.json"},
	{Set: "855", GenName: "generate/855_004010", GoldenFile: "roundtrip/855.golden.json"},
	{Set: "856", GenName: "generate/856_004010_sotpi", GoldenFile: "roundtrip/856.golden.json"},
	{Set: "810", GenName: "generate/810_004010", GoldenFile: "roundtrip/810.golden.json"},
	{Set: "940", GenName: "generate/940_004010", GoldenFile: "roundtrip/940.golden.json"},
	{Set: "945", GenName: "generate/945_004010", GoldenFile: "roundtrip/945.golden.json"},
	{Set: "204", GenName: "generate/204_004010", GoldenFile: "roundtrip/204.golden.json"},
	{Set: "214", GenName: "generate/214_004010", GoldenFile: "roundtrip/214.golden.json"},
}
