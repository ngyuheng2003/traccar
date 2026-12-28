# Evidence guide

The complete report is `REPORT.md`; the same content is used as the pull request description.
All source analysis refers to baseline `c007359c8dd181930d9b4a19b41a140cf52e4131`.

| File | Purpose |
|---|---|
| `01_source_extracts.txt` / `01_existing_failed_login.png` | Baseline numbered source and a real browser screenshot of excerpts |
| `02_static_analysis.txt` / `02_ast_calls.json` / `02_static_analysis.png` | Actual Tree-sitter AST output and a browser screenshot |
| `03_git_history.txt` / `03_git_history.png` | Actual Git log, blame and show output; browser screenshot of selected output |
| `04_ripple_effect_graph.mmd` / `.png` | Editable dependency diagram and labelled rendered graph |
| `05_manual_dependency_trace.png` | Browser screenshot of numbered source excerpts for the checked path |
| `06_analysis_tool_outputs.txt` | Final local verification command output |
| `07_ai_prompt.txt` | User's task prompt retained verbatim, including supplied scope |
| `08_assignment_crosscheck.md` | Official PDF checksum and requirements mapping |
| `analyze.py` / `requirements-analysis.txt` | Reproducible read-only syntax analysis and Git evidence collection |
| `render_evidence.py` | Creates genuine browser screenshots of stored excerpts and a drawn graph |

Reproduce from the repository root at the baseline, with evidence scripts available:

```text
python -m pip install -r docs/impact-analysis/23052808/requirements-analysis.txt
python docs/impact-analysis/23052808/analyze.py
python -m pip install Pillow==13.0.0
python docs/impact-analysis/23052808/render_evidence.py --browser "C:/path/to/installed/chromium.exe"
```

The renderer defaults to the installed Windows Microsoft Edge executable. Its HTML input contains escaped actual output; temporary HTML and browser profiles are discarded. Screenshots were visually inspected. These are not IDE or terminal captures. No application login, SQL persistence or changed Java behaviour was executed.

For additional interactive IDE evidence, open the pinned baseline with IntelliJ/Java support and use Find Usages on `LogAction.failedLogin` and Call Hierarchy on `SessionHelper.userLogin`. Preserve file paths and ref information in the captures. The custom AST tool's unresolved inherited receivers and simplified binding rules are disclosed in B2; use manual source checks for graph edges.
