# Assignment cross-check

Read all three pages of the supplied official PDF; rendered with Poppler and visually inspected.
PDF SHA-256: `6f819d0c37792b14fcc49963ba2aa8e4eb5ce781b653be68fc23c24a8237760b`.

| Requirement | Location / status |
|---|---|
| Behaviour-changing, moderate, individual CR | A1, two existing classes plus one proposed new class |
| Different team CR | Student-supplied allocation used; independent team confirmation remains with student |
| Analysis before code changes | Documentation/evidence only; production diff checked before commit |
| A1–A4 | Exact report headings |
| B1 source SIS | Two existing source-backed components; planned addition explicitly separated |
| B2 two tools, static tool, screenshots | Tree-sitter AST and Git; browser captures of genuine output, not IDE screenshots |
| AI prompt and marked candidates | 07_ai_prompt.txt and B3 |
| B3 five columns and graph | Six baseline rows; PNG and editable Mermaid |
| B4 actual two-hop path, FPIS, possible DIS | Reverse-call method projection, manual trace, configuration risk |
| B5 size, risk, tools | Estimates and limitations explicitly stated |
| Evidence path | docs/impact-analysis/23052808/ |
| PR full report, fork default base | REPORT.md is the PR body; master is the verified default |
| Reviewer/assignee and no merge | Verify in completion note after GitHub operations |

The PDF says “main branch”; the fork's actual default is `master`, which is used as the PR base.
The PDF gives 11 December 2026, 11:59 PM, but does not state a timezone.
