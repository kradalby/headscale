package tscompat

// Finding is one feature a tailnet uses, and what an import does with it.
type Finding struct {
	Area      string `json:"area"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Tailscale string `json:"tailscale"`
	Headscale string `json:"headscale,omitempty"`
	Status    Status `json:"status"`
	Import    Import `json:"import"`
	Note      string `json:"note,omitempty"`
	Issue     string `json:"issue,omitempty"`
	Uses      []Use  `json:"uses"`
}

// Report is what [Verify] found, in matrix order.
type Report struct {
	Findings []Finding `json:"findings"`
	// Unread is what the crawl could not read, so what the findings cannot
	// speak of.
	Unread []Unread `json:"unread,omitempty"`
}

// Blocked reports whether a finding stops the import.
func (r Report) Blocked() bool {
	for _, f := range r.Findings {
		if f.Import == Blocks {
			return true
		}
	}

	return false
}

// Verify reports every feature of the matrix that the tailnet uses, the
// keys no row knows, and whether Headscale's parser takes the policy.
func Verify(s *Snapshot) Report {
	r := Report{Unread: s.Unread}

	for _, area := range Matrix {
		for _, f := range area.Features {
			if f.Uses == nil {
				continue
			}

			uses := f.Uses(s)
			if len(uses) == 0 {
				continue
			}

			r.Findings = append(r.Findings, Finding{
				Area:      area.Name,
				ID:        f.ID,
				Name:      f.Name,
				Tailscale: f.Tailscale,
				Headscale: f.Headscale,
				Status:    f.Status,
				Import:    f.Import,
				Note:      f.Note,
				Issue:     f.Issue,
				Uses:      uses,
			})
		}
	}

	r.Findings = append(r.Findings, unknownKeys(s)...)
	r.Findings = append(r.Findings, policyCheck(s)...)

	return r
}
