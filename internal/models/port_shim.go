package models

// Plain-function wrappers over the CVE methods, so rust-anything can record and
// replay them against the Rust port (it cannot call methods). Each takes the CVE as
// JSON; invalid JSON yields an empty result instead of a decoder error, whose text is
// not part of the contract. Delete this file when the Rust port is lifted.

import "encoding/json"

func decodeCVE(cveJSON string) (CVE, bool) {
	var c CVE
	return c, json.Unmarshal([]byte(cveJSON), &c) == nil
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// PortCVEDetectedProduct wraps CVE.GetDetectedProduct.
func PortCVEDetectedProduct(cveJSON string) (string, string) {
	c, ok := decodeCVE(cveJSON)
	if !ok {
		return "", ""
	}
	return c.GetDetectedProduct()
}

// PortCVEAffectedProducts wraps CVE.GetAffectedProducts, as JSON.
func PortCVEAffectedProducts(cveJSON string) string {
	c, ok := decodeCVE(cveJSON)
	if !ok {
		return ""
	}
	return toJSON(c.GetAffectedProducts())
}

// PortCVELineage wraps CVE.GetLineage, as JSON.
func PortCVELineage(cveJSON string) string {
	c, ok := decodeCVE(cveJSON)
	if !ok {
		return ""
	}
	return toJSON(c.GetLineage())
}

// PortCVECPEs wraps CVE.GetCPEs, as JSON.
func PortCVECPEs(cveJSON string) string {
	c, ok := decodeCVE(cveJSON)
	if !ok {
		return ""
	}
	return toJSON(c.GetCPEs())
}

// PortCVEAddAffectedProduct wraps CVE.AddAffectedProduct and returns the products, as JSON.
func PortCVEAddAffectedProduct(cveJSON, vendor, product, version string, unconfirmed bool) string {
	c, ok := decodeCVE(cveJSON)
	if !ok {
		return ""
	}
	c.AddAffectedProduct(vendor, product, version, unconfirmed)
	return toJSON(c.AffectedProducts)
}

// PortCVEVendorAdvisory wraps CVE.GetVendorAdvisory and HasVendorAdvisory, as JSON.
func PortCVEVendorAdvisory(cveJSON, vendor string) string {
	c, ok := decodeCVE(cveJSON)
	if !ok {
		return ""
	}
	return toJSON(map[string]any{"has": c.HasVendorAdvisory(), "advisory": c.GetVendorAdvisory(vendor)})
}
