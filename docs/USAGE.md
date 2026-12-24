# Using BLACKSITE: a first assessment

All steps work in the UI; the CLI equivalents are shown. Replace `1` with your workspace id.

1. **Explore safely first.** *Workspaces -> Load sample data* (`blacksite sample load`). The sample workspace is labelled, scans are disabled, and every page has data to look at.
2. **Create a workspace and register scope** (*Scope*): a domain, IP or small CIDR, an authorisation note, and the confirmation checkbox. Use *Scope check* to test any URL without contacting it.
   `blacksite workspace create "Home Lab"` · `blacksite target add 1 192.168.56.0/24 --note "My lab" --i-am-authorised`
3. **Preview scans.** New workspaces are in **simulation mode**: *Preview scan* lists what would be done, and sends nothing.
4. **Go live deliberately.** *Workspaces -> Simulation mode off* (asks for confirmation) or `blacksite workspace set 1 --simulation off --max-rps 5`. Raise the rate limit only if the target can take it.
5. **Run modules** (each one needs its target inside the registered scope):
   - `blacksite intel domain 1 example.com` (domain intelligence)
   - `blacksite recon scan 1 192.168.56.0/24 --ports top` (lab ranges only)
   - `blacksite vulnerabilities scan 1 https://app.example.com/ --checks headers,cookies,cors,methods,exposure,tls`
   - `blacksite vulnerabilities nmap 1 192.168.56.0/24 --ports top` (Nmap service/version detection with safe scripts; lab ranges only; needs Nmap installed)
   - input checks (lab targets only): add `input` and a URL with a parameter, e.g. `http://127.0.0.1:8099/vuln/xss?name=guest`
6. **Triage findings** (*Vulnerabilities*): read the evidence, attach notes or PNG screenshots, mark `accepted`, `false_positive` or `fixed`. A fixed finding that reappears is reopened automatically.
7. **Practise in the lab** (*Exploit Lab*, `blacksite lab run 1`): see each weakness exploited on the vulnerable version and blocked on the patched one. To scan the lab, register `127.0.0.1`, start the lab, and scan `http://127.0.0.1:<port>/vuln/...` (`blacksite lab start 1` keeps it running).
8. **Model attack paths** (*Attack Paths*): add identities, permissions and asset links *with the basis for each* and mark only what you verified. `blacksite attackpaths show 1`.
9. **Report** (*Reports*, `blacksite report generate 1 --title "Q4 review" --out report.pdf`).
10. **Emergency stop** (sidebar, `blacksite stop`) halts running scans within one request and blocks new ones until released.

## How to read the scores
- **Severity** is potential impact. **Confidence** (0-100) is how sure the tool is that it is a true positive. **Verified** means the weakness itself was directly observed (not just inferred). **Risk** = severity weight x confidence (0-10).
- **Attack-path risk** = 10 x asset criticality/5 x product of edge likelihoods; a path is *verified* only if every edge is. Set criticality (1-5) on the Recon page.
