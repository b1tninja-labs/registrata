# Where every claim in this repository comes from

| Document | Status | Published | Verified against the publisher record on |
|---|---|---|---|
| RFC 2167 | Informational (Legacy stream), current; obsoletes RFC 1714 | 1997-06 | 2026-11-09 |
| RFC 1714 | Obsolete (by RFC 2167) | 1994-11 | 2026-11-09 |
| RFC 3912 | Draft Standard, current | 2004-09 | 2026-11-09 |
| RFC 7480 | Internet Standard (STD 95), current | 2015-03 | 2026-11-09 |
| RFC 9082 | Internet Standard (STD 95); obsoletes RFC 7482 | 2021-06 | 2026-11-09 |
| RFC 9083 | Internet Standard (STD 95); obsoletes RFC 7483 | 2021-06 | 2026-11-09 |
| RFC 9224 | Internet Standard (STD 95); obsoletes RFC 7484 | 2022-03 | 2026-11-09 |
| RFC 8288 | Proposed Standard; obsoletes RFC 5988 | 2017-10 | 2026-11-09 |
| RFC 8982 | Proposed Standard (RDAP partial response) | 2021-02 | 2026-11-09 |
| RFC 9537 | Proposed Standard (RDAP redacted fields) | 2024-03 | 2026-11-09 |
| RFC 8977 | Proposed Standard (RDAP sorting and paging), not implemented | 2021-01 | 2026-11-09 |
| RFC 8521 | Best Current Practice 221 (RDAP object tagging), not implemented | 2018-11 | 2026-11-09 |
| RFC 9536 | Proposed Standard (RDAP reverse search), not implemented | 2024-04 | 2026-11-09 |
| RFC 9560 | Proposed Standard (RDAP federated authentication), not implemented | 2024-04 | 2026-11-09 |
| RFC 9877 | Proposed Standard (RDAP geofeed), not implemented | 2025-10 | 2026-11-09 |
| RFC 9910 | Proposed Standard (RDAP RIR search), not implemented | 2026-01 | 2026-11-09 |
| RFC 2606 | Best Current Practice 32; updated by RFC 6761 | 1999-06 | 2026-11-09 |
| RFC 7481 | Internet Standard (STD 95), published as Proposed Standard; the sixth member of STD 95 with RFC 7480, 9082, 9083 and 9224 (RDAP security services) | 2015-03 | 2026-11-13 |
| RFC 8056 | Proposed Standard (EPP and RDAP status mapping), implemented in `epp_status.py` | 2017-01 | 2026-11-13 |
| RFC 8605 | Informational (ICANN vCard extensions for RDAP: the CONTACT-URI property and the CC parameter, nothing about abuse contacts), implemented in `model._parse_vcard` | 2019-05 | 2026-11-13 |
| RFC 10037 | Proposed Standard (RDAP extension for DNS TTL values), new, not implemented | 2026-08 | 2026-11-13 |
| RFC 9110 | Internet Standard (STD 97), HTTP Semantics; section 10.2.3 defines `Retry-After`, read for `rdap.rate-limit-honor`; six verified errata, none on that section | 2022-06 | 2026-11-13 |
| RFC 7258 | Best Current Practice 188 (pervasive monitoring is an attack); cited by RFC 9224 section 3 paragraph 10 for preferring secure transport | 2014-05 | 2026-11-13 |
| RFC 6761 | Proposed Standard | 2013-02 | 2026-11-09 |

Known errata, checked 2026-11-09 and relevant to code here:

- **RFC 9083** has four verified errata. 7093 (section 4.1) corrects `rdapConformance` from "hints" to
  identifiers of registered specifications: it is normative, and this library treats an unknown entry as
  a fact to report, not noise. 7094 (section 2.1) changes the extension-prefix example to
  `lunarNIC_level_0`. 7340 (Appendix F) and 7986 (section 9) are editorial and example fixes.
- **RFC 9537** has one verified erratum (7876, section 4.2): the figure 13 and 14 examples give the
  `self` and `related` links the same `href`, which RFC 9083 forbids. Do not copy those examples into
  fixtures.
- **RFC 8288** has two verified errata (5319, section 1.1 and 5878, appendix B.2), neither of which
  changes the `Link` header parse this library performs.
- **RFC 8521** has two verified errata, both Technical, and both change what the open `rdap.object-tagging`
  row must assert. 5896 (section 3): the object tag registry is based on, not represented by, the RFC 7484
  structure, and it has an extra contact field. 6310 (section 4): the `rdapConformance` value is
  `rdap_objectTag`, not `rdap_objectTag_level_0`, because it must match the IANA registry. A test written
  from the printed text would pin the wrong string.
- **RFC 9910** has no verified erratum and one held for document update, 8801 (section 3.2): the relation
  search for autnums depends on server policy, and the search for reverse domain names depends on the
  relationship between the name and the addresses used to provision it. It matters for `rdap.rir-search`.
- **RFC 2606** has 0 verified errata and 2 on file, **RFC 6761** 0 verified and 3 on file. The code does not
  depend on the disputed text.
- **RFC 7481** (no errata) section 3.6 paragraph 3: the specific need for data integrity is assurance that
  HTTP 30x redirection hints and response elements are not modified in transit, and where the operator
  requires it HTTP over TLS MUST be used. It is why `rdap.redirect-policy` refuses an https to http
  redirect. **RFC 10037, 8056, 8605, 7258, 7480 and 9082** have no errata (9110 has six verified, none on
  section 10.2.3).
- **RFC 9224** (no errata) section 3 paragraph 3 says the elements of the Entry Array and of the Service URL
  Array are not ordered in any way, paragraph 10 says the secure versions SHOULD be preferred and tried
  first, and section 4 paragraph 3 says equally long matches are equivalent. The code used to take the first
  URL of the array; see `rdap.bootstrap-prefer-https`. Section 3 paragraph 13 puts bootstrap entries in
  A-label form, which is a rule about the registry, not about the query: RFC 9082 section 3.1.3 accepts
  A-labels or U-labels in a query. The client converts a U-label name to A-labels so that it can match the
  registry, and then sends the A-label form (`domain_alabel`). Section 4 paragraph 7 gives the root as the
  entry `""` (`rdap.bootstrap-root-entry`).
- RFC 2167 has no errata on file. Its section numbering is not machine-segmented in rfclib's index (see
  `ROADMAP.md`, "Known gap in the local RFC index"), so directive quotes are taken from the fetched text.

Rules this file follows, in the order they most often get broken:

1. Cite the document. A secondary write-up is a lead, not a source.
2. A section number is cited only if that section was read in full.
3. Errata are checked at each milestone freeze, not once at the start.
4. Where a claim came from a body outside the RFC series, that body is named here. The primarysource `iana`
   collection carries the IANA `assignments/` registries (fetched on demand, nothing shipped), which is where
   `tests/fixtures/iana/special-use-domain-names.xml` came from; it does not carry the RDAP bootstrap files
   under `data.iana.org/rdap/`, which are not in its catalogue, so those stay a runtime fetch. This project has
   two: the IANA RDAP bootstrap registry and the root zone database behind `special_names`, and, once
   `hosts.registrable-domain` lands, the public suffix list (a dated, vendored data file with its source URL,
   retrieval date and SHA-256 recorded here; never fetched at runtime). The `registrata.facts/1` output schema
   is this project's own contract and is described in `src/registrata/experimental/inventory.py`; its input,
   `pkgtrust.hosts/1`, belongs to pkgtrust.

Re-verify with the RFC library rather than memory: `info('RFCnnnn')` for current status, `errata('RFCnnnn')`
for corrections, and `read('RFCnnnn', view='normative')` for the MUST and SHOULD statements that become
obligation rows.
