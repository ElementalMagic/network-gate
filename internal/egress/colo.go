package egress

// coloCountry maps a Cloudflare datacenter code (the IATA code of the
// nearest airport, as /cdn-cgi/trace reports it in "colo=") to its country.
// Requests reach the nearest datacenter by anycast, so for a server in a
// hosting facility this is, almost always, the country the server is in —
// a measurement rather than a database guess. Unknown codes have no entry;
// the location then simply goes unconfirmed.
func coloCountry(colo string) string { return colos[colo] }

var colos = map[string]string{
	// Europe
	"AMS": "NL", "ATH": "GR", "SKG": "GR", "BCN": "ES", "MAD": "ES", "BEG": "RS",
	"BER": "DE", "DUS": "DE", "FRA": "DE", "HAM": "DE", "MUC": "DE", "STR": "DE", "TXL": "DE",
	"BOD": "FR", "CDG": "FR", "LYS": "FR", "MRS": "FR", "BRU": "BE", "BTS": "SK", "BUD": "HU",
	"CPH": "DK", "DUB": "IE", "ORK": "IE", "EDI": "GB", "LHR": "GB", "MAN": "GB",
	"FCO": "IT", "MXP": "IT", "PMO": "IT", "GOT": "SE", "ARN": "SE", "GVA": "CH", "ZRH": "CH",
	"HEL": "FI", "IST": "TR", "ESB": "TR", "ADB": "TR", "KBP": "UA", "KIV": "MD", "LCA": "CY",
	"LIS": "PT", "LUX": "LU", "OSL": "NO", "OTP": "RO", "PRG": "CZ", "RIX": "LV", "SOF": "BG",
	"TLL": "EE", "VIE": "AT", "VNO": "LT", "WAW": "PL", "ZAG": "HR", "LJU": "SI", "TIA": "AL",
	"SKP": "MK", "SJJ": "BA", "KEF": "IS", "MLA": "MT", "TGD": "ME",
	"DME": "RU", "SVO": "RU", "LED": "RU", "SVX": "RU", "KJA": "RU", "OVB": "RU", "KZN": "RU",
	"MSQ": "BY", "TBS": "GE", "EVN": "AM", "GYD": "AZ",
	// Central Asia
	"ALA": "KZ", "NQZ": "KZ", "TAS": "UZ", "FRU": "KG", "DYU": "TJ",
	// Middle East
	"AMM": "JO", "BAH": "BH", "BEY": "LB", "DOH": "QA", "DXB": "AE", "AUH": "AE", "FJR": "AE",
	"KWI": "KW", "MCT": "OM", "RUH": "SA", "JED": "SA", "DMM": "SA", "TLV": "IL", "HFA": "IL",
	"BGW": "IQ", "BSR": "IQ", "EBL": "IQ", "ISU": "IQ", "NJF": "IQ", "XNH": "IQ",
	// Africa
	"CAI": "EG", "ALG": "DZ", "ORN": "DZ", "TUN": "TN", "CMN": "MA", "RBA": "MA", "LOS": "NG",
	"ABJ": "CI", "ACC": "GH", "DKR": "SN", "OUA": "BF", "NBO": "KE", "MBA": "KE", "ADD": "ET",
	"DAR": "TZ", "EBB": "UG", "KGL": "RW", "JNB": "ZA", "CPT": "ZA", "DUR": "ZA", "MPM": "MZ",
	"LAD": "AO", "LUN": "ZM", "HRE": "ZW", "GBE": "BW", "WDH": "NA", "TNR": "MG", "MRU": "MU",
	"RUN": "RE", "JIB": "DJ", "FIH": "CD", "COO": "BJ", "LFW": "TG", "BKO": "ML", "NDJ": "TD",
	"LLW": "MW", "ASK": "CI", "FNA": "SL", "ROB": "LR", "BJL": "GM", "NKC": "MR", "BGF": "CF",
	"DLA": "CM", "LBV": "GA", "MSU": "LS", "MTS": "SZ", "SEZ": "SC", "KRT": "SD",
	// Asia
	"NRT": "JP", "HND": "JP", "KIX": "JP", "FUK": "JP", "OKA": "JP", "CTS": "JP",
	"ICN": "KR", "HKG": "HK", "TPE": "TW", "KHH": "TW", "MFM": "MO", "SIN": "SG",
	"KUL": "MY", "JHB": "MY", "KCH": "MY", "BKK": "TH", "CNX": "TH", "URT": "TH",
	"HAN": "VN", "SGN": "VN", "DAD": "VN", "MNL": "PH", "CEB": "PH", "CGY": "PH",
	"CGK": "ID", "DPS": "ID", "JOG": "ID", "SUB": "ID", "BTH": "ID", "PNK": "ID",
	"BOM": "IN", "DEL": "IN", "MAA": "IN", "BLR": "IN", "HYD": "IN", "CCU": "IN", "AMD": "IN",
	"COK": "IN", "NAG": "IN", "PAT": "IN", "BBI": "IN", "IXC": "IN", "KNU": "IN", "VTZ": "IN",
	"KTM": "NP", "DAC": "BD", "CGP": "BD", "JSR": "BD", "CMB": "LK", "MLE": "MV", "PBH": "BT",
	"ISB": "PK", "KHI": "PK", "LHE": "PK", "ULN": "MN", "PNH": "KH", "VTE": "LA", "RGN": "MM",
	"BWN": "BN",
	"PEK": "CN", "PKX": "CN", "SHA": "CN", "PVG": "CN", "CAN": "CN", "SZX": "CN", "CTU": "CN",
	"CKG": "CN", "HGH": "CN", "NKG": "CN", "WUH": "CN", "XIY": "CN", "TAO": "CN", "TSN": "CN",
	"CGO": "CN", "CSX": "CN", "KMG": "CN", "NNG": "CN", "FOC": "CN", "XMN": "CN", "HAK": "CN",
	"SHE": "CN", "DLC": "CN", "HRB": "CN", "LHW": "CN", "TYN": "CN", "KWE": "CN", "SJW": "CN",
	"TNA": "CN", "HFE": "CN", "KHN": "CN", "CGQ": "CN", "URC": "CN", "YIH": "CN",
	// Oceania
	"SYD": "AU", "MEL": "AU", "BNE": "AU", "PER": "AU", "ADL": "AU", "CBR": "AU", "HBA": "AU",
	"AKL": "NZ", "CHC": "NZ", "NOU": "NC", "PPT": "PF", "GUM": "GU", "NAN": "FJ", "SPN": "MP",
	// North America
	"ATL": "US", "BOS": "US", "BUF": "US", "CLT": "US", "ORD": "US", "CMH": "US", "DFW": "US",
	"DEN": "US", "DTW": "US", "IAH": "US", "IND": "US", "JAX": "US", "MCI": "US", "LAS": "US",
	"LAX": "US", "MEM": "US", "MIA": "US", "MSP": "US", "BNA": "US", "EWR": "US", "OMA": "US",
	"PHL": "US", "PHX": "US", "PDX": "US", "RIC": "US", "SMF": "US", "SLC": "US", "SAN": "US",
	"SJC": "US", "SEA": "US", "STL": "US", "TPA": "US", "IAD": "US", "BGR": "US", "MFE": "US",
	"OKC": "US", "ABQ": "US", "AUS": "US", "SAT": "US", "CLE": "US", "PIT": "US", "RDU": "US",
	"MCO": "US", "FSD": "US", "ANC": "US", "HNL": "US", "ORF": "US", "CHS": "US", "LIT": "US",
	"BOI": "US", "MSY": "US", "SFO": "US", "OAK": "US", "JFK": "US", "LGA": "US", "BWI": "US",
	"YYZ": "CA", "YUL": "CA", "YVR": "CA", "YYC": "CA", "YWG": "CA", "YOW": "CA", "YXE": "CA",
	"YHZ": "CA", "YEG": "CA",
	"MEX": "MX", "QRO": "MX", "GDL": "MX", "MTY": "MX",
	// Central America and the Caribbean
	"GUA": "GT", "SAP": "HN", "TGU": "HN", "SJO": "CR", "PTY": "PA", "SDQ": "DO", "STI": "DO",
	"KIN": "JM", "POS": "TT", "SJU": "PR", "CUR": "CW", "BGI": "BB", "NAS": "BS", "SAL": "SV",
	"MGA": "NI",
	// South America
	"BOG": "CO", "MDE": "CO", "CLO": "CO", "BAQ": "CO", "UIO": "EC", "GYE": "EC", "LIM": "PE",
	"ARI": "CL", "SCL": "CL", "CCP": "CL", "EZE": "AR", "COR": "AR", "NQN": "AR", "MVD": "UY",
	"ASU": "PY", "LPB": "BO", "VVI": "BO", "CCS": "VE", "PBM": "SR", "GEO": "GY", "CAY": "GF",
	"GRU": "BR", "GIG": "BR", "VCP": "BR", "POA": "BR", "CWB": "BR", "FLN": "BR", "BSB": "BR",
	"BEL": "BR", "FOR": "BR", "REC": "BR", "SSA": "BR", "CNF": "BR", "MAO": "BR", "GYN": "BR",
	"ITJ": "BR", "JOI": "BR", "CGB": "BR", "CXJ": "BR", "NVT": "BR", "QWJ": "BR", "RAO": "BR",
	"SJK": "BR", "SJP": "BR", "SOD": "BR", "UDI": "BR", "XAP": "BR", "CAW": "BR", "CFC": "BR",
	"CPV": "BR", "BNU": "BR", "PMW": "BR", "THE": "BR", "AJU": "BR", "MCZ": "BR", "NAT": "BR",
	"JDO": "BR", "IGU": "BR", "VIX": "BR",
}
