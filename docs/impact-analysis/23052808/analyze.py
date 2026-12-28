"""Read-only, bounded Java syntax analysis and Git history evidence.

Run from repository root with Python 3.12 and requirements-analysis.txt installed.
No Java sources are written. Receiver resolution is deliberately local/syntactic.
"""
from pathlib import Path
import subprocess
import json
import importlib.metadata
from tree_sitter import Language, Parser
import tree_sitter_java

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
BASE = 'c007359c8dd181930d9b4a19b41a140cf52e4131'
parser = Parser(Language(tree_sitter_java.language()))
TARGETS = {'LogAction', 'SessionResource', 'LoginService', 'SecurityRequestFilter',
           'Action', 'AuditResource', 'SessionHelper', 'OpenIdProvider', 'Storage',
           'DatabaseStorage', 'QueryBuilder', 'ExtendedModel', 'StreamWriter'}

def run(*args):
    p = subprocess.run(args, cwd=ROOT, capture_output=True, encoding='utf-8', errors='replace')
    return '$ ' + ' '.join(args) + '\n' + p.stdout + p.stderr + f'[exit {p.returncode}]\n'

def walk(node):
    yield node
    for child in node.named_children:
        yield from walk(child)

def txt(node):
    return node.text.decode('utf-8') if node is not None else ''

def owner(node, kinds):
    while node is not None:
        if node.type in kinds:
            return node
        node = node.parent
    return None

calls, refs, declarations, errors = [], [], [], []
files = sorted((ROOT / 'src/main/java').rglob('*.java'))
for file in files:
    data = file.read_bytes()
    tree = parser.parse(data)
    rel = file.relative_to(ROOT).as_posix()
    if tree.root_node.has_error:
        errors.append(rel)
    nodes = list(walk(tree.root_node))
    # This map is scoped to a top-level file, so ambiguous names are not resolved.
    bindings = {}
    for n in nodes:
        if n.type in ('field_declaration', 'local_variable_declaration', 'formal_parameter'):
            typ = txt(n.child_by_field_name('type'))
            for d in n.named_children:
                if d.type == 'variable_declarator':
                    bindings.setdefault(txt(d.child_by_field_name('name')), set()).add(typ)
            if n.type == 'formal_parameter':
                bindings.setdefault(txt(n.child_by_field_name('name')), set()).add(typ)
    cls = file.stem
    for n in nodes:
        if n.type in ('type_identifier', 'identifier') and txt(n) in TARGETS:
            refs.append((txt(n), rel, n.start_point.row + 1, n.type))
        if n.type == 'method_declaration' and cls in TARGETS:
            declarations.append((cls, txt(n.child_by_field_name('name')), rel,
                                 n.start_point.row + 1, n.end_point.row + 1))
        if n.type != 'method_invocation':
            continue
        method = owner(n.parent, {'method_declaration', 'constructor_declaration'})
        if method is None:
            continue
        receiver = txt(n.child_by_field_name('object'))
        name = txt(n.child_by_field_name('name'))
        types = bindings.get(receiver, set())
        receiver_type = next(iter(types)) if len(types) == 1 else ''
        if receiver in TARGETS:
            receiver_type = receiver
        if not receiver or receiver == 'this':
            receiver_type = cls
        if receiver_type in TARGETS or cls in TARGETS:
            args = n.child_by_field_name('arguments')
            calls.append({'caller': cls + '.' + txt(method.child_by_field_name('name')),
                          'receiver': receiver, 'syntactic_type': receiver_type or 'UNRESOLVED',
                          'method': name, 'arity': len(args.named_children), 'path': rel,
                          'line': n.start_point.row + 1, 'expression': txt(n).replace('\n', ' ')})

lines = ['STATIC ANALYSIS: Tree-sitter Java AST, read-only',
         'Baseline ' + BASE, f'Parsed Java files: {len(files)}',
         'Versions: ' + ', '.join(x + '=' + importlib.metadata.version(x)
                                  for x in ['tree-sitter', 'tree-sitter-java']),
         f'Files with syntax error flags: {len(errors)}', *errors,
         'LIMIT: syntax and local declared-type resolution only; no Java type checker,',
         'overload resolution, virtual dispatch, reflection or runtime execution.',
         'Call arrows below are CALLER -> CALLEE; ripple arrows reverse calls.',
         '\nFOCUSED CALL REFERENCES']
focus = [('SessionResource', 'LogAction', 'failedLogin'),
         ('SessionHelper', 'LogAction', 'login'),
         ('OpenIdProvider', 'SessionHelper', 'userLogin'),
         ('SessionResource', 'LoginService', 'login'),
         ('SecurityRequestFilter', 'LoginService', 'login'),
         ('LogAction', 'Storage', 'addObject'),
         ('AuditResource', 'Storage', 'getObjectsStream')]
for src, target, method in focus:
    matches = [c for c in calls if c['caller'].split('.')[0] == src
               and c['syntactic_type'] == target and c['method'] == method]
    lines.append(f'{src} -> {target}.{method}: {len(matches)} locally type-resolved AST call site(s)')
    for c in matches:
        lines.append(f"  {c['path']}:{c['line']} {c['caller']} -> {target}.{method}/{c['arity']}")
lines += ['\nMETHOD DECLARATIONS (inclusive source ranges)']
lines += [f'{c}.{m} {p}:{a}-{b}' for c,m,p,a,b in declarations]
lines += ['\nALL BOUNDED CALL SITES (unresolved entries are NOT confirmed edges)']
lines += [f"{c['path']}:{c['line']} {c['caller']} -> {c['syntactic_type']}.{c['method']}/{c['arity']} | {c['expression']}" for c in calls]
lines += ['\nAST TYPE/IDENTIFIER REFERENCES TO SIS (includes declarations, not only usages)']
lines += [f'{typ} {p}:{n} {kind}' for typ,p,n,kind in refs if typ in {'LogAction','SessionResource'}]
(OUT / '02_static_analysis.txt').write_text('\n'.join(lines)+'\n', encoding='utf-8')
(OUT / '02_ast_calls.json').write_text(json.dumps(calls, indent=2)+'\n', encoding='utf-8')

history = [run('git','--version'), run('git','rev-parse','HEAD'), run('git','remote','-v')]
for file in ['helper/LogAction.java','api/resource/SessionResource.java',
             'api/resource/AuditResource.java','model/Action.java']:
    history.append(run('git','log','-8','--oneline', BASE, '--','src/main/java/org/traccar/'+file))
for file, span in [('helper/LogAction.java','108,119'),('api/resource/SessionResource.java','126,150'),
                   ('api/resource/AuditResource.java','40,63')]:
    history.append(run('git','blame','-L',span,BASE,'--','src/main/java/org/traccar/'+file))
for sha in ['394f8fd32','88f72410e','ca6b67f9e']:
    history.append(run('git','show','--stat',sha))
(OUT / '03_git_history.txt').write_text('\n'.join(history), encoding='utf-8')

extracts = []
for name, start, end in [('helper/LogAction.java',39,51),('helper/LogAction.java',108,119),
        ('helper/LogAction.java',194,200),('api/resource/SessionResource.java',126,150),
        ('helper/SessionHelper.java',36,57),('database/OpenIdProvider.java',156,214),
        ('model/Action.java',23,30),('model/ExtendedModel.java',24,43),
        ('api/resource/AuditResource.java',40,65),('storage/DatabaseStorage.java',109,119),
        ('storage/QueryBuilder.java',172,202),('api/ApiResourceConfig.java',30,41),
        ('api/StreamWriter.java',42,60),('MainModule.java',143,151),('helper/WebHelper.java',39,53),
        ('helper/Log.java',195,204),('helper/Log.java',220,233)]:
    path = 'src/main/java/org/traccar/' + name
    text = subprocess.check_output(['git','show',BASE+':'+path],cwd=ROOT).decode('utf-8').splitlines()
    extracts.append(f'\n$ git show {BASE}:{path}  [lines {start}-{end}]')
    extracts += [f'{i}: {text[i-1]}' for i in range(start,min(end,len(text))+1)]
(OUT / '01_source_extracts.txt').write_text('\n'.join(extracts)+'\n', encoding='utf-8')
print('\n'.join(lines[:35]))
print('Saved AST calls, method ranges, full Git history commands and numbered baseline source extracts.')
