"""Detector de modelos e pacotes maliciosos.

Examina modelos (.pkl, .pt, .pth, .joblib, .bin, .ckpt) e pacotes de Python e npm (.whl, .tar.gz, .tgz, .zip)
só lendo o arquivo: nada é aberto com pickle, instalado ou executado.

Uso:  python detector.py arquivo1 arquivo2 ...
Precisa de tree-sitter==0.27.0 e tree-sitter-javascript==0.25.0. O scikit-learn é opcional.

SEGURO quer dizer "não achei nada fora do comum". Não é garantia.
"""
import ast, base64, binascii, functools, io, json, os, pickletools, re, shlex, sys, tarfile, warnings, zipfile
import tree_sitter, tree_sitter_javascript


# ==================== PARTE 1: PACOTES DE PYTHON E NPM ====================
# AVISO = faz algo na instalação, mas às claras (vale olhar). SUSPEITO e PERIGOSO = alerta.
NOTA = {'SEGURO': 0, 'AVISO': 1, 'SUSPEITO': 2, 'PERIGOSO': 3}
LIMITE_ARQUIVO, LIMITE_TOTAL = 5_000_000, 200_000_000        # proteção contra pacote-bomba

METODOS = ('get', 'post', 'put', 'patch', 'delete', 'head', 'request')
REDE = ('urllib.request.', 'urllib.urlopen', 'urllib2.', *(f'{m}.{f}' for m in ('requests', 'httpx') for f in METODOS), 'http.client.',
        'socket.create_connection', 'ftplib.', 'smtplib.', 'aiohttp.ClientSession', 'aiohttp.request', 'asyncio.open_connection',
        'telnetlib.', 'xmlrpc.client.', 'poplib.', 'imaplib.', 'webbrowser.open', 'requests.Session', 'httpx.Client', 'urllib3.PoolManager')
CARREGA = ('pickle.load', 'cPickle.load', 'dill.load', 'marshal.load', 'ctypes.CDLL', 'ctypes.cdll.LoadLibrary', 'runpy.run_')
CONSULTAS = {'git', 'uname', 'ldconfig', 'sw_vers', 'which', 'where', 'lsb_release', 'getconf', 'nproc', 'ldd'}     # só perguntam algo
MODULOS_FORTES = {'os', 'subprocess', 'socket', 'urllib.request', 'http.client', 'requests', 'httpx', 'pickle', 'marshal', 'ctypes', 'builtins',
                  'pty', 'ftplib', 'smtplib', 'runpy', 'importlib', 'webbrowser'}
AGENDA_PY = re.compile(r'(^|\.)(Thread|Timer|Process|submit|start_new_thread|run_in_executor|call_soon|call_later|apply_async)$|^atexit\.register$|^(map|filter|signal\.signal)$')
COMANDOS_DE_MONTAGEM = {'git', 'hg', 'gcc', 'g++', 'cc', 'c++', 'clang', 'make', 'cmake', 'ninja', 'pkg-config', 'python', 'python3', 'pip', 'uname', 'ldd',
                        'ldconfig', 'xcrun', 'xcode-select', 'sw_vers', 'brew', 'cython', 'swig', 'protoc', 'cargo', 'rustc', 'go', 'autoconf', 'which', 'tar',
                        'node', 'npm', 'npx', 'yarn', 'pnpm', 'node-gyp', 'prebuild', 'prebuildify', 'cmake-js', 'nmake', 'msbuild', 'sphinx-build', 'twine',
                        'lsb_release', 'getconf', 'nproc', 'patch', 'configure', 'autogen.sh', 'install_name_tool', 'otool', 'chmod', 'where', 'make.exe'}
CASAS = re.compile(r'(^|\.)(github\.com|githubusercontent\.com|npmjs\.(org|com)|npmmirror\.com|nodejs\.org|pypi\.org|pythonhosted\.org|python\.org|electronjs\.org|yarnpkg\.com|w3\.org|mozilla\.org|apache\.org|opensource\.org)$')
ENDERECO = re.compile(r'https?://([\w.-]+)')
REGISTROS = re.compile(r'(^|\.)(github\.com|npmjs\.(org|com)|npmmirror\.com|yarnpkg\.com|pypi\.org|pythonhosted\.org)$')
INICIO = re.compile(r'\.(bashrc|bash_profile|zshrc|zprofile|profile)\b|\bcrontab\b|LaunchAgents|CurrentVersion.{1,4}Run\b|Start Menu.{0,20}Startup|autostart', re.I)
COMANDO = ('os.system', 'os.popen', 'os.exec', 'os.spawn', 'subprocess.', 'pty.spawn')
DECODIFICA = ('base64.b', 'base64.decode', 'base64.standard_b64decode', 'base64.urlsafe_b64decode', 'binascii.unhexlify',
              'binascii.a2b', 'codecs.decode', 'zlib.decompress', 'bytes.fromhex', 'bytearray.fromhex', 'marshal.loads',
              'gzip.decompress', 'lzma.decompress')
EXECUTA = {'eval', 'exec', 'builtins.eval', 'builtins.exec'}
BAIXA = re.compile(r'https?://|\b(curl|wget|powershell|certutil|bitsadmin|Invoke-WebRequest)\b', re.I)
SEGREDO = re.compile(r'\.ssh\b|\.aws\b|\.npmrc|\.pypirc|\.netrc|id_rsa|\.git-credentials|wallet\.dat|Login Data|/etc/passwd', re.I)
IGNORA = re.compile(r'(^|/)(tests?|testing|docs?|examples?|samples?|benchmarks?|node_modules|__tests__)/', re.I)


# ---------- abrir o pacote só na memória ----------
def le_pacote(caminho):
    """Devolve {nome do arquivo: texto}. Não grava nem instala nada."""
    dados, total = {}, 0

    def guarda(nome, tamanho, abre):
        nonlocal total
        nome = nome.replace('\\', '/')
        nome = nome.split('/', 1)[1] if '/' in nome and not caminho.endswith('.whl') else nome
        sem_ponto = '.' not in os.path.basename(nome) and tamanho < 200_000
        if not (sem_ponto or nome.endswith(('.py', '.js', '.cjs', '.mjs', '.json', '.pth', '.toml', '.cfg', '.gyp', '.gypi', '.sh'))) or tamanho > LIMITE_ARQUIVO:
            return
        total += tamanho
        if total > LIMITE_TOTAL:
            raise ValueError('pacote grande demais')
        dados[nome] = abre().decode('utf-8', 'replace').lstrip('\ufeff')

    caminho = str(caminho)
    if zipfile.is_zipfile(caminho):
        with zipfile.ZipFile(caminho) as z:
            for i in z.infolist():
                guarda(i.filename, i.file_size, lambda i=i: z.read(i))
    else:
        with tarfile.open(caminho) as t:
            for i in t:
                if i.isfile():
                    guarda(i.name, i.size, lambda i=i: t.extractfile(i).read())
    return dados


# ---------- Python ----------
def faz_conta(n, c):
    """Refaz a conta de um texto montado em pedaços, sem rodar o código. None quando não dá para saber."""
    try:
        v = _conta(n, c)
        return v if not isinstance(v, (str, bytes, list)) or len(v) < 100_000 else None
    except Exception:
        return None


def _conta(n, c):
    vai = lambda x: exige(faz_conta(x, c))
    if isinstance(n, ast.Constant):
        return n.value if isinstance(n.value, (str, bytes, int)) else None
    if isinstance(n, ast.Name):
        return c.get(n.id)
    if isinstance(n, (ast.List, ast.Tuple)):
        return [vai(e) for e in n.elts]
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
        return -vai(n.operand)
    if isinstance(n, ast.BinOp):
        a, b = vai(n.left), vai(n.right)
        if isinstance(n.op, ast.Add):
            return a + b
        if isinstance(n.op, ast.Mod) and isinstance(a, str):
            return a % (tuple(b) if isinstance(b, list) else b)
        if isinstance(a, int) and isinstance(b, int):
            return {ast.Sub: a - b, ast.BitXor: a ^ b}.get(type(n.op))
    if isinstance(n, ast.JoinedStr):
        return ''.join(str(vai(v.value if isinstance(v, ast.FormattedValue) else v)) for v in n.values)
    if isinstance(n, ast.Subscript):
        v = vai(n.value)
        if isinstance(n.slice, ast.Slice):
            return v[slice(*[None if x is None else vai(x) for x in (n.slice.lower, n.slice.upper, n.slice.step)])]
        return v[vai(n.slice)]
    if isinstance(n, (ast.ListComp, ast.GeneratorExp)) and len(n.generators) == 1 and not n.generators[0].ifs:
        return [exige(faz_conta(n.elt, {**c, n.generators[0].target.id: x})) for x in list(vai(n.generators[0].iter))[:2000]]
    if isinstance(n, ast.Call):
        f, args = n.func, n.args
        if isinstance(f, ast.Name):
            if f.id == 'map' and args[0].id in ('chr', 'ord', 'str'):
                return [{'chr': chr, 'ord': ord, 'str': str}[args[0].id](x) for x in vai(args[1])]
            if f.id in ('chr', 'ord', 'list', 'bytes', 'str') and len(args) == 1:
                return {'chr': chr, 'ord': ord, 'list': list, 'bytes': bytes, 'str': str}[f.id](vai(args[0]))
            if f.id == 'reversed':
                return list(vai(args[0]))[::-1]
        if isinstance(f, ast.Attribute):
            if f.attr in ('b64decode', 'b85decode', 'b32decode', 'unhexlify'):
                return getattr(binascii if f.attr == 'unhexlify' else base64, f.attr)(vai(args[0]))
            if f.attr == 'fromhex':
                return bytes.fromhex(vai(args[0]))
            if f.attr in ('join', 'replace', 'lower', 'upper', 'decode', 'encode', 'strip', 'split', 'format', 'swapcase'):
                return getattr(vai(f.value), f.attr)(*[vai(a) for a in args])
    return None


def exige(v):
    if v is None:
        raise ValueError
    return v


class LePython:
    """Percorre a árvore do código (AST) e anota só o que roda sozinho ao instalar ou importar."""
    def __init__(self, texto, tudo, chamadas=()):
        self.arvore, self.tudo = ast.parse(texto), tudo          # tudo=True: conta também dentro das funções
        self.apelidos, self.decodificados, self.sinais, self.textos = {}, set(), [], []
        self.funcoes = {n.name: n for n in self.arvore.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.vistas = set()
        self.soquete = False
        self.classes = {n.name: n for n in ast.walk(self.arvore) if isinstance(n, ast.ClassDef)}
        self.vindos, self.estrelas, self.fora = {}, [], []       # o que vem de outro arquivo do pacote, e o que é chamado de lá
        for n in ast.walk(self.arvore):
            if isinstance(n, ast.ImportFrom):
                for a in n.names:
                    if a.name == '*':
                        self.estrelas.append((n.level, n.module or ''))
                    else:
                        self.vindos[a.asname or a.name] = (n.level, n.module or '', a.name)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    self.vindos[a.asname or a.name.split('.')[0]] = (0, a.name if a.asname else a.name.split('.')[0], '')
        for n in ast.walk(self.arvore):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.apelidos[a.asname or a.name.split('.')[0]] = a.name if a.asname else a.name.split('.')[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.apelidos[a.asname or a.name] = f'{n.module}.{a.name}'
        self.constantes, donos = {}, {}
        for n in ast.walk(self.arvore):                          # nomes que recebem valor uma vez só
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                donos[n.id] = donos.get(n.id, 0) + 1
        for n in ast.walk(self.arvore):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and donos[n.targets[0].id] == 1:
                alvo, v = n.targets[0].id, faz_conta(n.value, self.constantes)
                if v is not None:
                    self.constantes[alvo] = v
                elif isinstance(n.value, (ast.Attribute, ast.Call, ast.Subscript, ast.Name)):
                    origem = self.nome(n.value)
                    if '?' not in origem and (origem in MODULOS_FORTES or self.forte(origem)):
                        self.apelidos[alvo] = origem
        self.bloco(self.arvore.body)
        for f in chamadas:                                       # funções que o setup.py usa deste arquivo
            if f in self.funcoes and f not in self.vistas:
                self.vistas.add(f)
                self.bloco(self.funcoes[f].body)
            self.metodos(f, ('__init__', '__new__', '__post_init__'))

    def junta(self, n):
        v = faz_conta(n, self.constantes)
        return v if isinstance(v, str) else None

    @staticmethod
    def forte(alvo):
        return alvo.startswith(REDE + COMANDO + CARREGA) or alvo in EXECUTA

    def nome(self, n):
        if isinstance(n, ast.Name):
            return self.apelidos.get(n.id, n.id)
        if isinstance(n, ast.Subscript):                         # vars(os)['system'], sys.modules['os']
            chave, base = self.junta(n.slice), n.value
            if chave and isinstance(base, ast.Call) and self.nome(base.func) == 'vars' and base.args:
                return f'{self.nome(base.args[0])}.{chave}'
            if chave and isinstance(base, ast.Attribute) and base.attr == '__dict__':
                return f'{self.nome(base.value)}.{chave}'
            if chave and ((isinstance(base, ast.Call) and self.nome(base.func) in ('globals', 'locals'))
                          or self.nome(base) in ('__builtins__', 'sys.modules')):
                return self.apelidos.get(chave, chave)
            return '?'
        if isinstance(n, ast.Attribute):
            return self.nome(n.value) + '.' + n.attr
        if isinstance(n, ast.Call):
            alvo = self.nome(n.func)
            if alvo in ('__import__', 'importlib.import_module') and n.args:
                return self.junta(n.args[0]) or '?'
            if alvo == 'getattr' and len(n.args) > 1:
                return f'{self.nome(n.args[0])}.{self.junta(n.args[1]) or "?"}'
        return '?'

    def tem_decodificacao(self, n):
        return any((isinstance(x, ast.Call) and self.nome(x.func).startswith(DECODIFICA))
                   or (isinstance(x, ast.Name) and x.id in self.decodificados) for x in ast.walk(n))

    def bloco(self, corpo):
        for n in corpo:
            self.visita(n)

    def visita(self, n):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and not self.tudo:
            for d in getattr(n, 'decorator_list', []):
                self.visita(d)
            return
        if isinstance(n, ast.If):
            teste = ast.unparse(n.test)
            if 'TYPE_CHECKING' in teste or ('__main__' in teste and not self.tudo):
                return self.bloco(n.orelse)
        if isinstance(n, ast.Assign) and self.tem_decodificacao(n.value):
            self.decodificados |= {x.id for a in n.targets for x in ast.walk(a) if isinstance(x, ast.Name)}
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            self.textos.append(n.value)
        if isinstance(n, ast.Call):
            self.chamada(n)
        for filho in ast.iter_child_nodes(n):
            self.visita(filho)

    def chamada(self, n):
        alvo = self.nome(n.func)
        parte = n.args[:1] if alvo in ('__import__', 'importlib.import_module') else n.args[1:2] if alvo == 'getattr' else []
        if parte and not isinstance(parte[0], ast.Constant) and (feito := self.junta(parte[0])):
            inteiro = feito if alvo != 'getattr' else f'{self.nome(n.args[0])}.{feito}'
            if not isinstance(parte[0], ast.Name) or inteiro in MODULOS_FORTES or self.forte(inteiro):
                self.sinais.append(('nome_montado', feito))
        elif isinstance(n.func, ast.Subscript) and self.forte(alvo):
            self.sinais.append(('nome_montado', alvo))
        argumentos = [*n.args, *[k.value for k in n.keywords]]
        if alvo == 'socket.socket':                              # criar o soquete sem conectar é só um teste
            self.soquete = True
            return
        if self.soquete and alvo.endswith(('.connect', '.connect_ex')):
            self.sinais.append(('rede', 'socket.connect'))
        if alvo in EXECUTA and any(self.tem_decodificacao(a) for a in argumentos):
            self.sinais.append(('executa_escondido', alvo))
        elif alvo in EXECUTA and argumentos:
            escrito = argumentos[0].value if isinstance(argumentos[0], ast.Constant) else None
            if isinstance(escrito, str):                         # texto à vista: lê o que ele faz
                try:
                    self.sinais += LePython(escrito.strip(), self.tudo).sinais
                except (SyntaxError, ValueError):
                    pass
            elif not self.tudo or faz_conta(argumentos[0], self.constantes) is not None:
                self.sinais.append(('executa_texto', alvo))
        elif alvo.startswith(CARREGA):
            if 'pickle' in alvo or alvo.startswith(('dill', 'marshal')):
                self.sinais.append(('carrega', alvo))            # biblioteca do sistema e runpy são comuns em pacote normal
        elif alvo.endswith(('.system', '.popen')) and '?' not in alvo and alvo.startswith('ctypes'):
            self.sinais.append(('carrega', alvo))
        elif alvo.startswith(REDE) and '__dict__' not in alvo and not alvo.endswith(('Error', 'Exception', '.Request')):
            self.sinais.append(('rede', alvo))
        elif alvo.startswith(COMANDO) and not alvo.endswith(('Error', 'list2cmdline', 'TimeoutExpired')):
            texto = ' '.join(x.value for a in argumentos for x in ast.walk(a)
                             if isinstance(x, ast.Constant) and isinstance(x.value, str))
            escondido = any(self.tem_decodificacao(a) for a in argumentos)
            tipo = 'comando_baixa' if BAIXA.search(texto) or escondido else 'comando'
            if not (tipo == 'comando' and not self.tudo and texto.split()[:1] and texto.split()[0] in CONSULTAS):
                self.sinais.append((tipo, f'{alvo}({texto[:60]!r})'))
            primeiro = faz_conta(argumentos[0], self.constantes) if argumentos else None
            if primeiro is None and argumentos and isinstance(argumentos[0], ast.List) and argumentos[0].elts:
                primeiro = faz_conta(argumentos[0].elts[0], self.constantes)
            primeiro = primeiro[0] if isinstance(primeiro, list) and primeiro else primeiro
            if isinstance(primeiro, str) and primeiro.split() and os.path.basename(primeiro.split()[0]) not in COMANDOS_DE_MONTAGEM:
                self.sinais.append(('comando_estranho', primeiro[:60]))
        if isinstance(n.func, ast.Name) and n.func.id in self.funcoes and n.func.id not in self.vistas and not self.tudo:
            self.vistas.add(n.func.id)                           # função do próprio arquivo chamada na hora
            self.bloco(self.funcoes[n.func.id].body)
        if self.tudo:
            return
        self.anota_fora(n.func)
        for a in argumentos if AGENDA_PY.search(alvo) else []:
            self.anota_fora(a)
        if isinstance(n.func, ast.Name):                         # classe criada na hora: roda o __init__
            self.metodos(n.func.id, ('__init__', '__new__', '__post_init__'))
        elif isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Call) and isinstance(n.func.value.func, ast.Name):
            self.metodos(n.func.value.func.id, (n.func.attr,))
        if AGENDA_PY.search(alvo):                               # função entregue para rodar em outra hora
            for a in argumentos:
                if isinstance(a, ast.Lambda):
                    self.visita(a.body)
                elif isinstance(a, ast.Name) and a.id in self.funcoes and a.id not in self.vistas:
                    self.vistas.add(a.id)
                    self.bloco(self.funcoes[a.id].body)
                elif self.forte(self.nome(a)):
                    self.sinais.append(('rede' if self.nome(a).startswith(REDE) else 'comando', self.nome(a)))

    def anota_fora(self, f):
        """Guarda a chamada quando a função pode estar em outro arquivo do pacote."""
        if isinstance(f, ast.Name) and f.id in self.vindos:
            nivel, modulo, nome = self.vindos[f.id]
            self.fora.append((nivel, modulo, nome))
        elif isinstance(f, ast.Name) and f.id not in self.funcoes and f.id not in self.classes:
            self.fora += [(nivel, modulo, f.id) for nivel, modulo in self.estrelas]
        elif isinstance(f, ast.Attribute):
            partes = ast.unparse(f).split('.')
            if partes[0] in self.vindos and all(p.isidentifier() for p in partes):
                nivel, modulo, nome = self.vindos[partes[0]]
                self.fora.append((nivel, '.'.join(p for p in (modulo, nome, *partes[1:-1]) if p), partes[-1]))

    def metodos(self, classe, nomes):
        for m in self.classes[classe].body if classe in self.classes else []:
            if isinstance(m, ast.FunctionDef) and m.name in nomes and (classe, m.name) not in self.vistas:
                self.vistas.add((classe, m.name))
                self.bloco(m.body)


def acha_modulo(arquivos, de, nivel, modulo):
    base = os.path.dirname(de)
    for _ in range(nivel - 1):
        base = os.path.dirname(base)
    resto = modulo.replace('.', '/')
    for b in ([base] if nivel else ['', 'src', 'lib', base]):
        for c in (f'{b}/{resto}.py', f'{b}/{resto}/__init__.py'):
            c = os.path.normpath(c)
            if c in arquivos:
                return c
    return None


def julga_python(nome, texto, instalacao, chamadas=(), arquivos=None, vistos=None):
    onde = 'ao instalar' if instalacao else 'ao importar'
    try:
        p = LePython(texto, tudo=instalacao and not chamadas, chamadas=chamadas)
    except (SyntaxError, ValueError, RecursionError):
        return [('SUSPEITO', f'{nome}: não consegui ler o código')] if instalacao else []
    alem = []
    vistos = set() if vistos is None else vistos
    for nivel, modulo, funcao in p.fora if arquivos and len(vistos) < 400 else []:     # segue a função até o arquivo dela
        outro = acha_modulo(arquivos, nome, nivel, modulo) if modulo or nivel else None
        if outro and outro != nome and (outro, funcao) not in vistos and len(arquivos[outro]) < 300_000:
            vistos.add((outro, funcao))
            alem += julga_python(outro, arquivos[outro], instalacao, (funcao, '__nada__'), arquivos, vistos)
    tipos = {}
    for tipo, detalhe in p.sinais:
        tipos.setdefault(tipo, detalhe)
    segredo = next((s.group() for t in p.textos if len(t) < 300 and (s := SEGREDO.search(t))), None)
    achados = []
    if 'executa_escondido' in tipos:
        achados.append(('PERIGOSO', f'{nome}: {onde}, roda código escondido por codificação'))
    if 'nome_montado' in tipos:
        achados.append(('SUSPEITO', f'{nome}: {onde}, monta em pedaços o nome "{tipos["nome_montado"]}"'))
    if 'comando_baixa' in tipos:
        achados.append(('PERIGOSO', f'{nome}: {onde}, roda comando que baixa algo ou está escondido: {tipos["comando_baixa"]}'))
    if 'rede' in tipos:
        grave = segredo or 'comando' in tipos
        achados.append(('PERIGOSO' if grave else 'SUSPEITO', f'{nome}: {onde}, acessa a internet com {tipos["rede"]}'
                        + (f' e cita {segredo}' if segredo else '') + (' e roda comando' if 'comando' in tipos else '')))
    elif segredo and instalacao:
        exato = re.search(r'id_rsa|\.pypirc|\.netrc|git-credentials|wallet\.dat|Login Data|/etc/passwd', segredo)
        arquivo = any(SEGREDO.search(t) and re.match(r'^[~/.\w\\ -]+$', t) and '/' in t for t in p.textos if len(t) < 300)
        achados.append(('SUSPEITO' if exato or arquivo else 'AVISO', f'{nome}: {onde}, cita arquivo de senha ({segredo})'))
    if 'comando' in tipos and not instalacao:                    # no setup.py, compilar com comando é comum
        achados.append(('SUSPEITO', f'{nome}: {onde}, roda comando {tipos["comando"]}'))
    if 'comando_estranho' in tipos and instalacao:
        achados.append(('SUSPEITO', f'{nome}: {onde}, roda um comando fora do normal: {tipos["comando_estranho"]}'))
    if 'executa_texto' in tipos:
        achados.append(('SUSPEITO', f'{nome}: {onde}, roda texto como código ({tipos["executa_texto"]})'))
    if 'carrega' in tipos:
        achados.append(('SUSPEITO', f'{nome}: {onde}, carrega objeto ou biblioteca com {tipos["carrega"]}'))
    inicio = next((s.group() for t in p.textos if len(t) < 300 and (s := INICIO.search(t))), None)
    if inicio and instalacao:
        achados.append(('SUSPEITO', f'{nome}: {onde}, mexe no que roda quando o computador ou o terminal abre ({inicio})'))
    link = next((t for t in p.textos if re.match(r'^[\w.-]+(\[.*\])?\s*@\s*https?://', t) and not REGISTROS.search(ENDERECO.search(t)[1])), None)
    if link and instalacao:
        achados.append(('SUSPEITO', f'{nome}: pede um pacote por link direto: {link[:80]}'))
    return achados + alem


def separa_python(arquivos, nome, instalado):
    """Diz quais arquivos rodam na instalação e quais vão para o computador de quem instala."""
    if instalado:                                                # .whl: tudo que está dentro é instalado
        return set(), {f for f in arquivos if f.endswith('.py')}
    config = ' '.join(arquivos.get(f, '') for f in ('setup.py', 'setup.cfg', 'pyproject.toml'))
    na_instalacao = {'setup.py'} & arquivos.keys()
    for m in re.findall(r'^\s*(?:from|import)\s+(\w+)', arquivos.get('setup.py', ''), re.M):
        na_instalacao |= {f'{m}.py', f'{m}/__init__.py'} & arquivos.keys()          # ajudantes que o setup.py importa
    pasta = re.search(r'backend-path\s*=\s*\[\s*["\']([^"\']+)', config)
    motor = re.search(r'build-backend\s*=\s*["\']([\w.]+)', config)
    if pasta and motor:                                          # instalador próprio, que vem dentro do pacote
        base = os.path.normpath(f'{pasta[1]}/{motor[1].replace(".", "/")}')
        na_instalacao |= {base + '.py', base + '/__init__.py'} & arquivos.keys()
    proprio = re.sub(r'[-_.]+', '_', (nome or '').lower())
    def vai(f):
        topo = f.split('/')[0]
        raiz = topo[:-3] if topo.endswith('.py') else topo
        if topo not in ('src', 'lib', topo[:-3] + '.py') and not any(
                a.startswith(topo + '/') and a.endswith('/__init__.py') for a in arquivos):
            return False                                         # pasta solta, que não é instalada
        return topo in ('src', 'lib') or raiz.lower() == proprio or re.search(rf'["\'\s]{re.escape(raiz)}["\'\s./*]', config)
    python = {f for f in arquivos if f.endswith('.py') and not IGNORA.search(f)
              and os.path.basename(f) not in ('conftest.py', 'setup.py', '__main__.py')}
    testes = {f for f in python if re.match(r'(test_\w+|\w+_tests?|tests?)\.py$', os.path.basename(f)) or re.search(r'(^|/)\w+_tests?/', f)}
    citados = set(re.findall(r'\w*test\w*', ' '.join(arquivos[f] for f in python - testes if f.endswith('__init__.py'))))
    python -= {f for f in testes if os.path.basename(f)[:-3] not in citados}          # testes que ninguém importa
    return na_instalacao, {f for f in python if vai(f)} or python


# ---------- JavaScript (etapa 5: pela árvore do código) ----------
JS_ESCONDIDO = re.compile(r'(\beval|\bnew\s+Function|\bFunction|\bvm\.runIn\w+)\s*\(\s*[^;]{0,80}?(Buffer\.from\([^;]{0,20000}?[\'"](base64|hex)[\'"]|\batob\s*\(|String\.fromCharCode)', re.S)
SO_REQUIRE = re.compile(r'''^[\s"';{}()]*(try|require\(\s*\\?['"][^'"]+['"]\s*\)|catch(\s*\(\w*\))?|[\s"';{}()])*$''')


def acha_js(arquivos, alvo):
    alvo = os.path.normpath(alvo).replace('\\', '/')
    return next((c for c in (alvo, alvo + '.js', alvo + '/index.js', alvo + '.cjs', alvo + '.mjs') if c in arquivos), None)


LINGUA = tree_sitter.Parser(tree_sitter.Language(tree_sitter_javascript.language()))
sys.setrecursionlimit(20000)

# ---------- o que é NORMAL na instalação de um pacote npm ----------
MONTADORES = {'node-gyp', 'node-gyp-build', 'node-gyp-build-optional-packages', 'prebuild-install', 'node-pre-gyp',
              'install-from-cache', 'echo', 'true', ':', 'exit'}
MODULOS_NORMAIS = {'fs', 'fs/promises', 'path', 'os', 'util', 'url', 'assert', 'events', 'process', 'stream', 'buffer', 'module',
                   'constants', 'crypto', 'zlib', 'string_decoder', 'readline', 'tty', 'timers', 'querystring', 'perf_hooks',
                   'console', 'stream/promises', 'async_hooks', 'v8', 'punycode', 'timers/promises', 'path/posix', 'util/types'}
JS_FORTES = {'child_process', 'http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'vm', 'worker_threads', 'cluster', 'inspector', 'repl'}
REQUIRE = re.compile(r'^(require|import|module\.require|(global\.|globalThis\.)?process\.(mainModule|main)\.require|require\.main\.require|module\.constructor\._load|module\._load)$')
COMANDOS_NORMAIS = {'ldd --version', 'which ldd', 'ps', 'npm bin', 'npm root', 'npm root -g', 'node -v', 'uname -a', 'uname -m'}              # só perguntam qual é o sistema
# ---------- o que não é normal rodar sozinho num import ----------
JS_LIGA = ('child_process.', 'http.get', 'http.request', 'https.get', 'https.request', 'http2.connect', 'net.connect',
           'net.createConnection', 'tls.connect', 'dgram.createSocket', 'dns.', 'fetch')
AGENDA = re.compile(r'(^|\.)(setTimeout|setImmediate|setInterval|nextTick|queueMicrotask|then|catch|finally)$')
ENTREGA = re.compile(r'(^|\.)(forEach|map|filter|reduce|some|every|find|sort|flatMap|from|then|catch|finally|setTimeout|setImmediate|setInterval|nextTick|queueMicrotask|on|once|addListener|call|apply|run)$')
FUNCAO = {'function_declaration', 'function_expression', 'arrow_function', 'method_definition', 'generator_function',
          'generator_function_declaration'}


class LeJs:
    """Percorre a árvore do JavaScript. instalacao=True conta tudo; False conta só o que roda no import."""
    def __init__(self, texto, instalacao, casa=None, pede=()):
        self.fora, self.saem = [], {}
        self.casa, self.constantes, self.classes, self.enderecos = casa or {}, {}, {}, {e.lower() for e in ENDERECO.findall(texto)}
        self.b, self.instalacao = texto.encode(), instalacao
        self.raiz = LINGUA.parse(self.b).root_node
        self.apelidos, self.funcoes, self.vistas, self.sinais, self.locais = {}, {}, set(), [], []
        self.prepara(self.raiz)
        self.visita(self.raiz) if not pede else None
        for f in pede:                                           # funções que outro arquivo do pacote chamou
            alvo = self.saem.get(f)
            alvo = self.funcoes.get(alvo) if isinstance(alvo, str) else alvo
            alvo = alvo or self.funcoes.get(f)
            if alvo is not None:
                self.corpo(alvo)

    def t(self, n):
        return self.b[n.start_byte:n.end_byte].decode('utf-8', 'replace')

    def texto(self, n):
        v = self.conta(n)
        return v if isinstance(v, str) else None

    def conta(self, n):
        """Refaz a conta de um texto montado em pedaços, sem rodar nada. None quando não dá para saber."""
        try:
            v = self._conta(n)
            return v if v is None or isinstance(v, int) or len(v) < 100_000 else None
        except Exception:
            return None

    def _conta(self, n):
        if n is None:
            return None
        vai = lambda x: exige(self.conta(x))
        if n.type == 'string':
            t = self.t(n)[1:-1]
            return re.sub(r'\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})', lambda m: chr(int(m[1][1:], 16)), t)
        if n.type == 'template_string':
            return ''.join(str(vai(f.named_children[0])) if f.type == 'template_substitution' else self.t(f) for f in n.named_children)
        if n.type == 'number':
            return int(self.t(n), 0)
        if n.type == 'identifier':
            return self.constantes.get(self.t(n))
        if n.type == 'array':
            return [vai(x) for x in n.named_children]
        if n.type == 'parenthesized_expression' and n.named_child_count:
            return vai(n.named_children[0])
        if n.type == 'binary_expression' and n.child_by_field_name('operator').type == '+':
            a, b = vai(n.child_by_field_name('left')), vai(n.child_by_field_name('right'))
            return a + b if type(a) is type(b) else str(a) + str(b)
        if n.type == 'call_expression':
            f, args = n.child_by_field_name('function'), self.args(n)
            if self.t(f) == 'String.fromCharCode':
                return ''.join(chr(vai(a)) for a in args)
            if self.t(f) == 'atob':
                return base64.b64decode(vai(args[0])).decode()
            if f.type == 'member_expression':
                feito, objeto = self.t(f.child_by_field_name('property')), f.child_by_field_name('object')
                if feito == 'toString' and objeto.type == 'call_expression' and self.t(objeto.child_by_field_name('function')) == 'Buffer.from':
                    d = [vai(a) for a in self.args(objeto)]
                    if isinstance(d[0], list):
                        return bytes(d[0]).decode()
                    return {'base64': base64.b64decode, 'hex': bytes.fromhex}[d[1]](d[0]).decode() if len(d) > 1 else d[0]
                if feito in ('join', 'split', 'reverse', 'concat', 'toLowerCase', 'toUpperCase', 'trim'):
                    v, a = vai(objeto), [vai(x) for x in args]
                    if feito == 'join':
                        return (a[0] if a else ',').join(v)
                    if feito == 'split':
                        return v.split(a[0]) if a[0] else list(v)
                    if feito == 'reverse':
                        return v[::-1]
                    return v + ''.join(a) if feito == 'concat' else {'toLowerCase': v.lower, 'toUpperCase': v.upper, 'trim': v.strip}[feito]()
        return None

    def args(self, n):
        a = n.child_by_field_name('arguments')
        return a.named_children if a is not None and a.type == 'arguments' else []

    def nome(self, n):
        if n.type in ('identifier', 'import', 'property_identifier'):
            return self.apelidos.get(self.t(n), self.t(n))
        if n.type == 'member_expression':
            return f"{self.nome(n.child_by_field_name('object'))}.{self.t(n.child_by_field_name('property'))}"
        if n.type == 'subscript_expression':
            return f"{self.nome(n.child_by_field_name('object'))}.{self.texto(n.child_by_field_name('index')) or '?'}"
        if n.type in ('parenthesized_expression', 'await_expression') and n.named_child_count:
            return self.nome(n.named_children[-1])
        if n.type == 'call_expression':
            f = self.t(n.child_by_field_name('function'))
            if REQUIRE.search(f) and self.args(n):
                return re.sub('^node:', '', self.texto(self.args(n)[0]) or '?')
        return '?'

    def prepara(self, raiz):
        """Anota apelidos (const cp = require('child_process')) e funções do arquivo."""
        fila = [raiz]
        while fila:
            n = fila.pop()
            if n.type == 'class_declaration':
                self.classes[self.t(n.child_by_field_name('name'))] = n.child_by_field_name('body')
            if n.type == 'variable_declarator':
                alvo, valor = n.child_by_field_name('name'), n.child_by_field_name('value')
                if alvo.type == 'identifier':                    # guarda o texto, se o nome só recebe valor uma vez
                    v = self.conta(valor) if self.t(alvo) not in self.constantes else None
                    self.constantes[self.t(alvo)] = v
                if valor is not None and alvo.type == 'identifier' and valor.type in FUNCAO:
                    self.funcoes[self.t(alvo)] = valor
                elif valor is not None and valor.type in ('call_expression', 'member_expression', 'await_expression', 'subscript_expression'):
                    origem = self.nome(valor)
                    if '?' not in origem and alvo.type == 'identifier' and origem != self.t(alvo):
                        self.apelidos[self.t(alvo)] = origem
                    elif '?' not in origem and alvo.type == 'object_pattern':
                        for p in alvo.named_children:
                            chave = p.child_by_field_name('key') or p
                            novo = p.child_by_field_name('value') or p
                            self.apelidos[self.t(novo)] = f'{origem}.{self.t(chave)}'
            elif n.type == 'import_statement' and n.child_by_field_name('source') is not None:
                fonte = re.sub('^node:', '', self.texto(n.child_by_field_name('source')) or '?')
                self.importa(fonte)
                for c in n.named_children:
                    if c.type == 'import_clause':
                        for p in c.named_children:
                            if p.type == 'identifier':
                                self.apelidos[self.t(p)] = fonte
                            elif p.type == 'namespace_import':
                                self.apelidos[self.t(p.named_children[0])] = fonte
                            elif p.type == 'named_imports':
                                for e in p.named_children:
                                    k, a = e.child_by_field_name('name'), e.child_by_field_name('alias')
                                    self.apelidos[self.t(a or k)] = f'{fonte}.{self.t(k)}'
                continue
            elif n.type == 'export_statement' and n.child_by_field_name('source') is not None:
                self.importa(self.texto(n.child_by_field_name('source')) or '?')
            elif n.type == 'assignment_expression':              # exports.nome = ..., module.exports = {...}
                esquerda, valor = self.t(n.child_by_field_name('left')), n.child_by_field_name('right')
                if re.match(r'(module\.)?exports(\.\w+)?$', esquerda):
                    nome = '' if esquerda.endswith('exports') else esquerda.rsplit('.', 1)[1]
                    if valor.type in FUNCAO or valor.type == 'identifier':
                        self.saem[nome] = self.t(valor) if valor.type == 'identifier' else valor
                    for p in valor.named_children if valor.type == 'object' else []:
                        if p.type == 'shorthand_property_identifier':
                            self.saem[self.t(p)] = self.t(p)
                        elif p.type == 'method_definition':
                            self.saem[self.t(p.child_by_field_name('name'))] = p
                        elif p.type == 'pair':
                            v = p.child_by_field_name('value')
                            if v.type in FUNCAO or v.type == 'identifier':
                                self.saem[self.t(p.child_by_field_name('key'))] = self.t(v) if v.type == 'identifier' else v
            elif n.type == 'export_statement' and n.child_by_field_name('value') is not None:
                v = n.child_by_field_name('value')
                self.saem['default'] = self.t(v) if v.type == 'identifier' else v
            if n.type == 'function_declaration':
                self.funcoes[self.t(n.child_by_field_name('name'))] = n
            fila += reversed(n.named_children)

    def importa(self, modulo):
        if modulo.startswith('.'):
            self.locais.append(modulo)
        elif self.instalacao and modulo in JS_FORTES:
            self.sinais.append(('AVISO', f'usa o módulo "{modulo}"'))    # o que decide é o que ele faz com o módulo
        elif self.instalacao and modulo not in MODULOS_NORMAIS:
            raiz = '/'.join(modulo.split('/')[:2 if modulo.startswith('@') else 1])
            self.sinais.append(('AVISO', f'usa o pacote "{modulo}"') if raiz in self.casa.get('pacotes', ())
                               or self.casa.get('proprio') and raiz.startswith(self.casa['proprio'])
                               else ('SUSPEITO', f'usa o pacote "{modulo}", que não está na lista dele'))

    def corpo(self, f):
        if f.id not in self.vistas:
            self.vistas.add(f.id)
            for c in f.named_children:
                self.visita(c)

    def visita(self, n):
        if n.type in FUNCAO and not self.instalacao:
            return                                               # só roda se alguém chamar
        if n.type in ('call_expression', 'new_expression'):
            self.chamada(n)
        for c in n.named_children:
            self.visita(c)

    def lugar(self):
        """AVISO se todos os endereços do arquivo são de casas conhecidas ou do próprio projeto. Sem endereço, SUSPEITO."""
        site = self.casa.get('site', '')
        return 'AVISO' if self.enderecos and all(CASAS.search(e) or (site and e.endswith(site)) for e in self.enderecos) else 'SUSPEITO'

    def comando(self, ultimo, args):
        """Na instalação: comando de montagem ou que não dá para ler vira AVISO; comando escrito e desconhecido, SUSPEITO."""
        c = self.conta(args[0]) if args else None
        if isinstance(c, str) and c in COMANDOS_NORMAIS:
            return
        palavra = os.path.basename(c.split()[0]).lower() if isinstance(c, str) and c.split() else None
        if palavra is None and args and args[0].type == 'template_string' and args[0].named_children[:1] and args[0].named_children[0].type == 'string_fragment':
            palavra = (self.t(args[0].named_children[0]).split() or [None])[0]
        palavra = re.sub(r'\.(cmd|exe)$', '', palavra) if palavra else None
        mostra = self.t(args[0])[:60] if args else ''
        baixa = isinstance(c, str) and BAIXA.search(c)
        embaralhado = c is None and re.search(r'Buffer\.from|atob|fromCharCode', mostra)
        nivel = 'SUSPEITO' if embaralhado or baixa or (palavra and palavra not in COMANDOS_DE_MONTAGEM | MONTADORES - {'echo', 'true', ':', 'exit'} | {'unzip', 'ditto', 'sysctl', 'wslpath', 'hash', 'export'}) else 'AVISO'
        self.sinais.append((nivel, f'roda comando na instalação: {mostra}'))

    def chamada(self, n):
        f = n.child_by_field_name('function') or n.child_by_field_name('constructor')
        args, cru = self.args(n), self.t(f) if f.end_byte - f.start_byte < 200 else ''
        if REQUIRE.search(cru) and args:
            alvo = self.texto(args[0])
            montado = args[0].type not in ('string', 'template_string')
            limpo = re.sub('^node:', '', alvo or '')
            if montado and (limpo in JS_FORTES or (alvo is None and self.instalacao and re.search(
                    r'fromCharCode|Buffer|atob|reverse|split|charCodeAt', self.t(args[0])))):
                self.sinais.append(('SUSPEITO', f'carrega um módulo com nome montado: {alvo or "?"}'))
            elif alvo:
                self.importa(limpo)
            elif self.instalacao:
                self.sinais.append(('AVISO', 'carrega um módulo que só dá para saber na hora'))
            return
        if cru.endswith('.then') or f.type == 'member_expression' and self.t(f.child_by_field_name('property')) == 'then':
            origem = self.nome(f.child_by_field_name('object'))       # import('http').then(h => h.get(...))
            for a in args[:1] if '?' not in origem else []:
                p = a.child_by_field_name('parameter') or a.child_by_field_name('parameters')
                p = p.named_children[0] if p is not None and p.type == 'formal_parameters' and p.named_child_count else p
                if p is not None and p.type == 'identifier':
                    self.apelidos[self.t(p)] = origem
        alvo = self.nome(f)
        if n.type == 'new_expression' and alvo in ('worker_threads.Worker', 'Worker') and self.instalacao:
            claro = args and self.texto(args[0]) and self.texto(args[0]).endswith('js')
            self.sinais.append(('AVISO' if claro else 'SUSPEITO', 'roda código em outra linha de execução'))
        ultimo = re.sub(r'^(globalThis|global|window|self)\.', '', alvo)
        ligado = ultimo.startswith(JS_LIGA) and (ultimo != 'fetch' or 'fetch' not in self.funcoes) and not (
            ultimo.startswith('fetch') and ultimo != 'fetch')
        if f.type == 'subscript_expression' and f.child_by_field_name('index').type != 'string' and (
                ligado or ultimo in ('eval', 'Function') or ultimo.startswith('vm.')):
            self.sinais.append(('SUSPEITO', f'chama uma função com nome montado: {ultimo}'))
        if ultimo in ('eval', 'Function') or ultimo.startswith('vm.run'):
            if self.instalacao or ultimo.startswith('vm.run') or (args and self.texto(args[-1]) is None):
                self.sinais.append(('SUSPEITO', f'roda texto como código ({ultimo})'))
        elif ligado and self.instalacao and ultimo.startswith('child_process.'):
            self.comando(ultimo, args)
        elif ligado and not (ultimo.startswith('child_process.') and args and self.texto(args[0]) in COMANDOS_NORMAIS):
            self.sinais.append((self.lugar() if self.instalacao else 'SUSPEITO', f'chama {ultimo}'))
        if alvo.startswith('.') and '?' not in alvo:             # função de outro arquivo do pacote
            m = re.match(r'(\.{1,2}(?:/[\w.@-]+?)*?(?:\.[cm]?js)?)(?:\.(\w+))?$', alvo)
            if m:
                self.fora.append((m[1], m[2] or ''))
        if self.instalacao:
            return
        dentro = f.named_children[0] if f.type == 'parenthesized_expression' and f.named_child_count else f
        if dentro.type in FUNCAO:                                # funções que rodam na hora ou logo depois
            self.corpo(dentro)
        elif cru in self.funcoes:
            self.corpo(self.funcoes[cru])
        elif n.type == 'new_expression' and cru in self.classes:
            for m in self.classes[cru].named_children:
                if m.type == 'method_definition' and self.t(m.child_by_field_name('name')) == 'constructor':
                    self.corpo(m)
        for a in args if ENTREGA.search(cru.split('.')[-1] if '.' in cru else self.t(f)[-20:]) else []:      # função entregue para rodar logo
            if a.type in FUNCAO:
                self.corpo(a)
            elif AGENDA.search(cru) and self.t(a) in self.funcoes:
                self.corpo(self.funcoes[self.t(a)])


def segue_chamadas(arquivos, de, chamadas, casa):
    """Liga um arquivo ao outro: examina a função que o import chamou, no arquivo em que ela está."""
    achados, fila, vistos = [], [(de, *c) for c in chamadas], set()
    while fila and len(vistos) < 40:
        origem, modulo, funcao = fila.pop(0)
        alvo = acha_js(arquivos, os.path.join(os.path.dirname(origem), modulo))
        if not alvo or alvo.endswith('.json') or (alvo, funcao) in vistos or len(arquivos[alvo]) > 1_500_000:
            continue
        vistos.add((alvo, funcao))
        try:
            js = LeJs(arquivos[alvo], False, casa, pede=(funcao, *(['default'] if not funcao else [])))
        except RecursionError:
            continue
        achados += [(v, f'{alvo}: ao importar, {s}') for v, s in dict.fromkeys(js.sinais)]
        fila += [(alvo, *c) for c in js.fora]
    return achados


def segue_js(arquivos, inicio, instalacao, casa=None, limite=150):
    """Examina um arquivo e os outros do pacote que ele carrega."""
    achados, fila, vistos, onde = [], [inicio], set(), 'ao instalar' if instalacao else 'ao importar'
    while fila and len(vistos) < limite:
        f = fila.pop(0)
        if f in vistos:
            continue
        vistos.add(f)
        if f.endswith('.json'):
            continue
        texto = arquivos[f]
        if not instalacao and len(texto) > 1_500_000:
            continue
        try:
            js = LeJs(texto, instalacao, casa)
        except RecursionError:
            if instalacao:
                achados.append(('SUSPEITO', f'{f}: {onde}, código complicado demais para ler'))
            continue
        achados += [(v, f'{f}: {onde}, {s}') for v, s in dict.fromkeys(js.sinais)]
        if not instalacao:
            achados += segue_chamadas(arquivos, f, js.fora, casa)
        if instalacao and (m := INICIO.search(texto)):
            achados.append(('SUSPEITO', f'{f}: {onde}, mexe no que roda quando o computador ou o terminal abre ({m.group()})'))
        for l in js.locais:
            achado = acha_js(arquivos, os.path.join(os.path.dirname(f), l))
            if achado:
                fila.append(achado)
    return achados


def julga_comando(arquivos, scripts, etapa, linha, casa=None, fundo=0):
    """Confere cada comando da instalação contra a lista do que é normal. O resto dá alerta."""
    try:
        lexico = shlex.shlex(linha, posix=True, punctuation_chars='();<>|&')
        lexico.whitespace_split, lexico.commenters = True, ''
        partes = list(lexico)
    except ValueError:
        return [('SUSPEITO', f'{etapa}: comando que não consegui ler: {linha[:80]}')]
    comandos, atual, pula = [], [], False
    for p in partes:
        if p and set(p) <= set('();<>|&'):
            if p == '|':
                return [('SUSPEITO', f'{etapa}: manda o resultado de um comando para outro: {linha[:80]}')]
            if set(p) <= set('<>&') and set(p) & set('<>'):
                pula = True
                if atual and atual[-1] in ('1', '2'):
                    atual.pop()
                continue
            comandos.append(atual)
            atual = []
        elif pula:
            pula = False
        else:
            atual.append(p)
    achados = []
    for c in [*comandos, atual]:
        while c and (c[0] == 'cross-env' or re.match(r'^\w+=', c[0])):
            c = c[1:]
        if not c or c[0] in MONTADORES:
            continue
        if c[0] == 'node' and len(c) > 1:
            if c[1] in ('-e', '--eval', '-p') and len(c) > 2:
                falso = {**arquivos, '(comando)': c[2]}
                achados += [(v, m.replace('(comando)', etapa)) for v, m in segue_js(falso, '(comando)', True, casa)]
                continue
            alvo = None if c[1].startswith('-') else acha_js(arquivos, c[1])
            if alvo:
                achados += segue_js(arquivos, alvo, True, casa)
                continue
        if c[0] in ('npm', 'yarn', 'pnpm') and len(c) > 2 and c[1] == 'run' and isinstance(scripts.get(c[2]), str) and fundo < 3:
            achados += julga_comando(arquivos, scripts, etapa, scripts[c[2]], casa, fundo + 1)
            continue
        texto = arquivos.get(os.path.normpath(c[1])) if c[0] in ('sh', 'bash') and len(c) > 1 else None
        if texto:                                                # script de terminal que vem no pacote
            lugares = ENDERECO.findall(texto)
            claro = lugares and all(CASAS.search(e) for e in lugares) and not re.search(r'base64|\beval\b|\|\s*(ba)?sh\b', texto)
            achados.append(('AVISO' if claro else 'SUSPEITO', f'{etapa}: roda o script {c[1]}'))
            continue
        if re.sub(r'\.(cmd|exe)$', '', c[0]) in COMANDOS_DE_MONTAGEM - {'npx', 'node', 'python', 'python3', 'pip', 'npm', 'yarn', 'pnpm'}:
            achados.append(('AVISO', f'{etapa}: comando de montagem: {" ".join(c)[:80]}'))
            continue
        achados.append(('PERIGOSO' if BAIXA.search(' '.join(c)) else 'SUSPEITO',
                        f'{etapa}: comando fora do normal: {" ".join(c)[:80]}'))
    return achados


def julga_gyp(arquivos, casa):
    """Lê a receita do node-gyp: os comandos entre <!( ) e as ações."""
    achados, texto = [], '\n'.join(t for f, t in arquivos.items() if f in ('binding.gyp', 'common.gypi', 'binding.gypi'))
    comandos = []
    for m in re.finditer(r'<!@?\(', texto):
        fundo, i = 1, m.end()
        while i < len(texto) and fundo:
            fundo += {'(': 1, ')': -1}.get(texto[i], 0)
            i += 1
        comandos.append(re.sub(r'\\(["\'])', r'\1', texto[m.end():i - 1]))
    for m in re.finditer(r'["\']action["\']\s*:\s*\[(.*?)\]', texto, re.S):
        comandos.append(' '.join(a or b for a, b in re.findall(r'"([^"]*)"|\'([^\']*)\'', m[1])))
    for c in comandos:
        c = c.strip()
        dentro = re.match(r'(?:sh|bash)\s+-c\s+(["\'])(.*)\1$', c, re.S)
        c = dentro[2] if dentro else c
        m = re.match(r'node\s+(?:-p|-e|-pe|--print|--eval)\s+(["\'])(.*)\1$', c, re.S)
        if m:                                                    # só pode perguntar onde fica um pacote
            falso = {**arquivos, '(receita)': m[2]}
            achados += [(v, x.replace('(receita): ao instalar', 'binding.gyp')) for v, x in segue_js(falso, '(receita)', True, casa) if v != 'AVISO']
            continue
        for pedaco in re.split(r'\|\||&&|[|;]', re.sub(r'"[^"]*[|;][^"]*"|\'[^\']*[|;][^\']*\'', 'x', c)):
            p = pedaco.split()
            palavra = os.path.basename(p[0]) if p else ''
            alvo = acha_js(arquivos, p[1]) if palavra == 'node' and len(p) > 1 else None
            if alvo:
                achados += segue_js(arquivos, alvo, True, casa)
            elif not p or p[0].startswith('<') or palavra == 'echo' and re.search('[$%]', pedaco) and not BAIXA.search(c):
                continue                                         # variável da própria receita, ou pergunta por variável
            elif palavra not in COMANDOS_DE_MONTAGEM | {'cut', 'sed', 'grep', 'head', 'tail', 'tr', 'awk', 'true', 'xargs'} or BAIXA.search(pedaco):
                achados.append(('SUSPEITO', f'binding.gyp: comando fora do normal na receita: {c[:80]}'))
    return achados


def julga_npm(arquivos):
    try:
        pacote = json.loads(arquivos['package.json'])
    except ValueError:
        return [('SUSPEITO', 'package.json estragado')]
    scripts, achados = pacote.get('scripts') or {}, []
    grupos = [pacote.get(g) for g in ('dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies')]
    grupos = [g for g in grupos if isinstance(g, dict)]
    site = ENDERECO.search(str(pacote.get('homepage') or ''))
    proprio = str(pacote.get('name') or '')
    casa = {'proprio': proprio.split('/')[0] + '/' if proprio.startswith('@') else proprio + '-' if proprio else '', 'pacotes': {n for g in grupos for n in g} | {pacote.get('name')}, 'site': '.'.join(site[1].lower().split('.')[-2:]) if site else ''}
    for g in ('dependencies', 'optionalDependencies'):
        for n, v in (pacote.get(g) if isinstance(pacote.get(g), dict) else {}).items():
            if isinstance(v, str) and re.match('https?://', v):
                achados.append(('AVISO' if REGISTROS.search(ENDERECO.search(v)[1]) else 'SUSPEITO', f'package.json: pede o pacote "{n}" por link direto: {v[:80]}'))
    if 'binding.gyp' in arquivos:
        achados += julga_gyp(arquivos, casa)
    for etapa in ('preinstall', 'install', 'postinstall'):
        if isinstance(scripts.get(etapa), str):
            achados += julga_comando(arquivos, scripts, etapa, scripts[etapa], casa)
    principal = pacote.get('main') if isinstance(pacote.get('main'), str) else 'index.js'
    for inicio in {acha_js(arquivos, principal), acha_js(arquivos, 'index.js')} - {None}:
        achados += segue_js(arquivos, inicio, False, casa)
    for f, texto in arquivos.items():                            # código escondido em qualquer lugar do pacote
        if f.endswith(('.js', '.cjs', '.mjs')) and not IGNORA.search(f) and JS_ESCONDIDO.search(texto):
            achados.append(('PERIGOSO', f'{f}: roda código escondido por codificação'))
        if (f.endswith(('.js', '.cjs', '.mjs')) or texto.startswith('#!/usr/bin/env node')) and not IGNORA.search(f):
            achados += uso_npm(f, texto)
    return achados


# ---------- o que só acontece quando alguém USA o pacote (etapa 8) ----------
# Usar a internet é normal numa biblioteca. O que não é normal: rodar o que veio dela, esconder o endereço, ou mandar dados para uma caixa anônima.
CAIXAS = re.compile(r'(?:(?:https?|wss?)://|["\'`])[\w.%{}$-]*?(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|webhook\.site/|requestbin\.\w+/|requestrepo\.com|\boastify\.com|\boast\.\w+|burpcollaborator|pipedream\.net|interact\.sh|ngrok(?:-free)?\.(?:io|app|dev)|pastebin\.com|jsonkeeper\.com|npoint\.io|transfer\.sh|gofile\.io|hastebin|rentry\.co|trycloudflare\.com)', re.I)
QUEM = re.compile(r'gethostname|getpass\.getuser|platform\.node\(|uuid\.getnode|os\.getlogin|os\.hostname\(|userInfo\(')
IP_NU = re.compile(r'(?:https?|tcp|wss?)://(?!127\.|10\.|0\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|256\.|100\.64\.|1\.2\.3\.4|1\.1\.1\.1|8\.8\.)\d{1,3}(?:\.\d{1,3}){3}\b')
COFRES = {'navegador': r'Login Data|Local State|cookies\.sqlite|logins\.json|User Data', 'carteira': r'wallet\.dat|Exodus|Electrum|metamask|nkbihfbeogaeaoehlefnkodbefgpgknn',
          'chave': r'\.ssh\b|id_rsa|authorized_keys', 'nuvem': r'\.aws\b|\.azure\b|gcloud|\.kube\b', 'pacote': r'\.npmrc|\.pypirc|\.netrc|git-credentials', 'conversa': r'Telegram Desktop|tdata|discord[\\/ ]+Local Storage|leveldb'}
EMBARALHADO = re.compile(r'\b_0x[0-9a-f]{4,}\b')


def cofres(texto):
    return [k for k, v in COFRES.items() if re.search(v, texto)]


class UsoPython(ast.NodeVisitor):
    """Segue o que veio da internet, dentro de um arquivo, até ver se vira código ou comando."""
    def __init__(self, texto):
        self.p = LePython.__new__(LePython)
        LePython.__init__(self.p, texto, tudo=True)
        self.sujos, self.achados, self.caminhos, self.rede = set(), {}, set(), False
        for _ in range(4):                                       # repete até a sujeira parar de se espalhar
            antes = len(self.sujos) + len(self.caminhos)
            self.visit(self.p.arvore)
            if len(self.sujos) + len(self.caminhos) == antes:
                break

    def sujo(self, n):
        for x in ast.walk(n):
            if isinstance(x, ast.Call):
                alvo = self.p.nome(x.func)
                if alvo.startswith(REDE) and not alvo.endswith(('Error', 'Request', '.Session', 'Exception')):
                    self.rede = True
                    return True
                if isinstance(x.func, ast.Attribute) and x.func.attr in ('recv', 'recvfrom') and 'socket' in self.p.apelidos.values():
                    return True
                if isinstance(x.func, ast.Attribute) and '()' + x.func.attr in self.sujos or isinstance(x.func, ast.Name) and '()' + x.func.id in self.sujos:
                    return True
            if isinstance(x, (ast.Name, ast.Attribute)) and ast.unparse(x) in self.sujos:
                return True
        return False

    def visit_FunctionDef(self, n):
        nomes = [self.p.nome(x.func) for x in ast.walk(n) if isinstance(x, ast.Call)]
        if 'socket.socket' in nomes and any(a.endswith('.connect') for a in nomes) and any(a.startswith(COMANDO) for a in nomes):
            self.achados['abre uma conexão e roda comandos na mesma função'] = 'SUSPEITO'
        antes = set(self.sujos)
        self.generic_visit(n)
        if any(isinstance(x, ast.Return) and x.value is not None and self.sujo(x.value) for x in ast.walk(n)):
            volta = True
        else:
            volta = False
        locais = {x.id for x in ast.walk(n) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}
        self.sujos = antes | {t for t in self.sujos if t not in locais} | ({'()' + n.name} if volta else set())     # nome local não vaza
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, n):
        self.generic_visit(n)
        if self.sujo(n.value):
            for a in n.targets:
                self.sujos |= {ast.unparse(x) for x in ([a] if not isinstance(a, ast.Tuple) else a.elts) if isinstance(x, (ast.Name, ast.Attribute))}

    def visit_With(self, n):
        for i in n.items:
            if i.optional_vars is not None and self.sujo(i.context_expr):
                self.sujos.add(ast.unparse(i.optional_vars))
        self.generic_visit(n)
    visit_AsyncWith = visit_With

    def visit_For(self, n):
        if self.sujo(n.iter) and isinstance(n.target, ast.Name):
            self.sujos.add(n.target.id)
        self.generic_visit(n)

    def visit_Call(self, n):
        self.generic_visit(n)
        alvo, args = self.p.nome(n.func), [*n.args, *[k.value for k in n.keywords]]
        cru = ast.unparse(n.func)
        if alvo in EXECUTA or alvo in ('compile', 'types.FunctionType', 'marshal.loads'):
            if any(self.sujo(a) for a in args[:1]) and alvo != 'compile':
                self.achados['roda como código o que veio da internet'] = 'SUSPEITO'
            elif alvo in EXECUTA and args and self.p.tem_decodificacao(args[0]):
                self.achados['roda código escondido por codificação'] = 'SUSPEITO'
        elif alvo.startswith(COMANDO) or alvo == 'os.startfile':
            if args and self.sujo(args[0]):
                self.achados['roda como comando o que veio da internet'] = 'SUSPEITO'
            elif args and self.caminhos & {ast.unparse(x) for x in ast.walk(args[0]) if isinstance(x, (ast.Name, ast.Attribute))}:
                self.achados['roda um arquivo que baixou'] = 'SUSPEITO'
        elif alvo == 'urllib.request.urlretrieve' and len(args) > 1:
            self.caminhos.add(ast.unparse(args[1]))
        elif cru.endswith(('.write', '.write_bytes')) and args and self.sujo(args[0]):
            self.caminhos |= getattr(self, 'abertos', set())
            if cru.endswith('.write_bytes'):
                self.caminhos.add(cru[:-12])
        if cru in ('open', 'io.open') and args and len(args) > 1 and isinstance(args[1], ast.Constant) and 'w' in str(args[1].value) and isinstance(args[0], (ast.Name, ast.Attribute)):
            self.abertos = {ast.unparse(args[0])}
        if alvo.startswith(REDE) and args:
            url = faz_conta(args[0], self.p.constantes)
            url = url.decode('utf-8', 'ignore') if isinstance(url, bytes) else url
            if isinstance(url, str) and re.match('https?://', url) and self.p.tem_decodificacao(args[0]):
                self.achados['esconde o endereço que acessa'] = 'SUSPEITO'


def uso_python(f, texto):
    if len(texto) > 1_000_000:
        return []
    achados = {}
    if len(texto) < 250_000 and re.search(r'requests|urllib|httpx|http\.client|aiohttp|socket|base64|marshal|zlib', texto) and re.search(r'exec|eval|subprocess|popen|os\.|b64|fromhex', texto):
        try:
            achados.update(UsoPython(texto).achados)
        except (SyntaxError, ValueError, RecursionError):
            pass
    codigo = re.sub(r'(?m)^\s*#.*$', '', re.sub(r'(?s)(?m:^)\s*[rRuUbB]?("""|\'\'\').*?\1', '', texto))
    if QUEM.search(codigo) and re.search(r'\b(requests|httpx)\.(post|put)\(|urlopen\(', codigo) or re.search(r'os\.walk\(|\.walk\(', codigo) and re.search(r'\.post\([^)]{0,200}files\s*=', codigo):
        achados['junta dados deste computador e envia pela internet'] = 'SUSPEITO'
    achados.update(sinais_de_envio(codigo, bool(re.search(r'\b(requests|urllib|httpx|http\.client|aiohttp|socket)\b', codigo))))
    return [(v, f'{f}: quando usado, {m}') for m, v in achados.items()]


def sinais_de_envio(texto, rede):
    achados = {}
    if (m := CAIXAS.search(texto)):
        achados[f'fala com uma caixa anônima ({m.group()})'] = 'SUSPEITO'
    if rede and (m := IP_NU.search(texto)):
        achados[f'fala com um número de IP direto ({m.group()})'] = 'SUSPEITO'
    if rede and len(c := cofres(texto)) >= 2:
        achados[f'procura segredos de {" e ".join(c)} e usa a internet'] = 'SUSPEITO'
    return achados


JS_BUSCA = re.compile(r'^(fetch|axios|got|request|needle|superagent|node-fetch|undici|https?)(\.(get|post|request|fetch|default))?$')


class UsoJs:
    """O mesmo para o JavaScript: segue o que veio da internet até eval, Function, vm ou child_process."""
    def __init__(self, texto):
        self.js = LeJs(texto, False)
        self.sujos, self.achados, self.arquivos = set(), {}, set()
        chamadas, atribui, fila = [], [], [self.js.raiz]
        while fila:
            n = fila.pop()
            if n.type in ('call_expression', 'new_expression'):
                chamadas.append(n)
            elif n.type in ('variable_declarator', 'assignment_expression', 'augmented_assignment_expression'):
                atribui.append(n)
            fila += n.named_children
        self.ids = {}
        for _ in range(5):
            antes = len(self.sujos)
            for n in atribui:
                valor = n.child_by_field_name('value') or n.child_by_field_name('right')
                if valor is not None and valor.type not in FUNCAO and self.sujo(valor):
                    self.sujos |= self.nomes(n.child_by_field_name('name') or n.child_by_field_name('left'))
            for n in chamadas:
                f = n.child_by_field_name('function')
                if f is not None and (self.busca(n) or f.type == 'member_expression' and self.sujo(f.child_by_field_name('object'))):
                    for a in self.js.args(n):                    # (resposta) => ... recebe o que veio da internet
                        if a.type in FUNCAO:
                            p = a.child_by_field_name('parameters') or a.child_by_field_name('parameter')
                            self.sujos |= self.nomes(p) - {'err', 'error', 'e', 'resolve', 'reject'} if p is not None else set()
            if len(self.sujos) == antes:
                break
        for n in chamadas:
            self.confere(n)
        fila = [self.js.raiz]
        while fila:
            n = fila.pop()
            if n.type in FUNCAO and n.end_byte - n.start_byte < 3000:
                t = self.js.t(n)
                if re.search(r'net\.(Socket|connect|createConnection)\b', t) and re.search(r'\b(spawn|exec)(Sync)?\(', t):
                    self.achados['abre uma conexão e roda comandos na mesma função'] = 'SUSPEITO'
            fila += n.named_children

    def nomes(self, n):
        saida, fila = set(), [n]
        while fila:
            x = fila.pop()
            if x.type in ('identifier', 'shorthand_property_identifier_pattern'):
                saida.add(self.js.t(x))
            elif x.type != 'member_expression':
                fila += x.named_children
        return saida

    def busca(self, n):
        f = n.child_by_field_name('function')
        return f is not None and f.end_byte - f.start_byte < 200 and bool(JS_BUSCA.match(self.js.nome(f).removeprefix('globalThis.')))

    def sujo(self, n):
        fila = [n]
        while fila:
            x = fila.pop()
            if x.type == 'identifier' and self.js.t(x) in self.sujos or x.type == 'call_expression' and self.busca(x):
                return True
            if x.type not in FUNCAO:
                fila += [c for i, c in enumerate(x.named_children) if not (x.type == 'member_expression' and c.type == 'property_identifier')]
        return False

    def confere(self, n):
        f = n.child_by_field_name('function') or n.child_by_field_name('constructor')
        if f.end_byte - f.start_byte > 200:
            return
        alvo, args = re.sub(r'^(globalThis|global|window)\.', '', self.js.nome(f)), self.js.args(n)
        if (alvo in ('eval', 'Function') or alvo.startswith('vm.')) and args and any(self.sujo(a) for a in args):
            self.achados['roda como código o que veio da internet'] = 'SUSPEITO'
        elif alvo.startswith('child_process.') and args:
            if self.sujo(args[0]) or len(args) > 1 and args[1].type == 'array' and self.sujo(args[1]):
                self.achados['roda como comando o que veio da internet'] = 'SUSPEITO'
            elif self.arquivos & (self.nomes(args[0]) | (self.nomes(args[1]) if len(args) > 1 else set())):
                self.achados['roda um arquivo que baixou'] = 'SUSPEITO'
        elif re.search(r'writeFile(Sync)?$|createWriteStream$', alvo) and args and args[0].type == 'identifier' and (len(args) < 2 or self.sujo(args[1])):
            self.arquivos |= self.nomes(args[0])
        elif self.busca(n) and args:
            url = self.js.texto(args[0])
            if url and url.startswith('http') and re.search(r'atob|Buffer|fromCharCode|reverse', self.js.t(args[0]) + ' '.join(
                    t for t in re.findall(r'(\w+)\s*=\s*(?:atob|Buffer\.from|String\.fromCharCode)', self.js.b.decode('utf-8', 'replace')) if t in self.js.t(args[0]))):
                self.achados['esconde o endereço que acessa'] = 'SUSPEITO'


def uso_npm(f, texto):
    achados = {}
    if len(EMBARALHADO.findall(texto[:300_000])) > 30:
        achados['código embaralhado de propósito (nomes como _0x1a2b)'] = 'SUSPEITO'
    rede = bool(re.search(r'\bfetch\s*\(|["\x27](node:)?(https?|net|dgram|dns|tls|axios|got|node-fetch|undici|request|ws)["\x27]|XMLHttpRequest', texto))
    enxuto = len(texto) < 400_000 and max(map(len, texto.split('\n'))) < 3000
    if rede and enxuto and re.search(r'\beval\b|\bFunction\b|\bvm\b|child_process|atob|fromCharCode|Buffer', texto):
        try:
            achados.update(UsoJs(texto).achados)
        except RecursionError:
            pass
    if enxuto and QUEM.search(texto) and re.search(r'method:\s*["\']POST|\.post\(', texto):
        achados['junta dados deste computador e envia pela internet'] = 'SUSPEITO'
    if enxuto:
        achados.update(sinais_de_envio(re.sub(r'(?m)^\s*(//|\*|/\*).*$', '', texto), rede))
    return [(v, f'{f}: quando usado, {m}') for m, v in achados.items()]


# ---------- nome parecido com o de um pacote famoso ----------
def distancia_1(a, b):
    """Verdadeiro se um erro de digitação separa a de b: trocar, faltar, sobrar ou inverter uma letra."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((k for k, (x, z) in enumerate(zip(a, b)) if x != z), min(len(a), len(b)))
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:] or (
        len(a) == len(b) and a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def examina_pacote(caminho, nome=None, famosos=()):
    """Examina .tar.gz, .tgz, .zip ou .whl sem instalar. Devolve (veredito, motivos)."""
    achados = []
    try:
        arquivos = le_pacote(caminho)
    except Exception as erro:
        return 'SUSPEITO', [f'não consegui abrir ({type(erro).__name__})']
    if nome:
        limpo = re.sub(r'[-_.]+', '-', nome.lower())
        parecido = next((f for f in famosos if len(f) >= 6 and not f[-1].isdigit() and limpo not in famosos and distancia_1(limpo, f)), None)
        if parecido:
            leve = limpo.rstrip('s') == parecido.rstrip('s') or limpo[0] != parecido[0]       # plural ou outra inicial: engano menos provável
            achados.append(('AVISO' if leve else 'SUSPEITO', f'nome quase igual ao famoso "{parecido}"'))
    if 'package.json' in arquivos and 'setup.py' not in arquivos and 'pyproject.toml' not in arquivos:
        achados += julga_npm(arquivos)
    else:
        na_instalacao, instalados = separa_python(arquivos, nome, str(caminho).endswith('.whl'))
        usadas = set(re.findall(r'\w+', arquivos.get('setup.py', ''))) | {'__nada__'}
        for f in sorted(na_instalacao):                          # no ajudante, só conta o que o setup.py usa
            tudo = f == 'setup.py' or 'setup.py' not in arquivos or not re.search(
                rf'\b{re.escape(os.path.basename(os.path.dirname(f)) if f.endswith("__init__.py") else f[:-3])}\b', arquivos['setup.py'])
            achados += julga_python(f, arquivos[f], instalacao=True, chamadas=() if tudo else usadas, arquivos=arquivos)
        vistos = set()
        for f in sorted(instalados):
            achados += julga_python(f, arquivos[f], instalacao=False, arquivos=arquivos, vistos=vistos)
            achados += uso_python(f, arquivos[f])
        for f, texto in arquivos.items():
            if f.endswith('.pth') and not IGNORA.search(f) and re.search(r'^import[ \t]', texto, re.M):
                achados.append(('SUSPEITO', f'{f}: roda código toda vez que o Python abre'))
    achados.sort(key=lambda a: -NOTA[a[0]])                      # o mais grave primeiro
    veredito = achados[0][0] if achados else 'SEGURO'
    return veredito, list(dict.fromkeys(m for _, m in achados)) or ['nada fora do comum']


# ==================== PARTE 2: MODELOS ====================
# Peças conhecidas e inofensivas: só servem para remontar dados.
CONHECIDAS = {
    'builtins': {'set', 'frozenset', 'bytearray', 'complex', 'range', 'slice', 'list', 'dict',
                 'tuple', 'int', 'float', 'str', 'bytes', 'bool', 'object'},
    'collections': {'OrderedDict', 'defaultdict', 'deque', 'Counter'},
    'datetime': {'datetime', 'date', 'time', 'timedelta', 'timezone'},
    'decimal': {'Decimal'},
    'copyreg': {'_reconstructor'},
    '_codecs': {'encode'},
    'numpy': {'ndarray', 'dtype'},
    'torch': {'FloatStorage', 'DoubleStorage', 'HalfStorage', 'BFloat16Storage', 'LongStorage',
              'IntStorage', 'ShortStorage', 'CharStorage', 'ByteStorage', 'BoolStorage', 'Size'},
    'torch._utils': {'_rebuild_tensor_v2', '_rebuild_parameter'},
}
CONHECIDAS['__builtin__'] = CONHECIDAS['builtins']    # nome antigo, do Python 2
for nucleo in ('numpy.core', 'numpy._core'):          # nome antigo e nome novo do NumPy
    CONHECIDAS[nucleo + '.multiarray'] = {'_reconstruct', 'scalar'}
    CONHECIDAS[nucleo + '.numeric'] = {'_frombuffer'}

PECAS_ETAPA1 = {modulo: set(nomes) for modulo, nomes in CONHECIDAS.items()}   # guardada para comparar

# Outras peças que podem ser CHAMADAS (acrescentadas na etapa 2, olhando só o grupo de ajuste).
MAIS_CONHECIDAS = {
    'fractions': {'Fraction'},
    'numpy': {'bool', 'bytes_', 'complex128', 'complex64', 'datetime64', 'float16', 'float32', 'float64',
        'int16', 'int32', 'int64', 'int8', 'longdouble', 'mean', 'object_', 'str_', 'timedelta64', 'uint16',
        'uint32', 'uint64', 'uint8', 'void'},
    'numpy.random._pickle': {'__bit_generator_ctor', '__generator_ctor', '__randomstate_ctor'},
    'numpy.random.bit_generator': {'SeedSequence', '__pyx_unpickle_SeedSequence'},
    'numpy.random._mt19937': {'MT19937'},
    'numpy.random._pcg64': {'PCG64', 'PCG64DXSM'},
    'numpy.random._philox': {'Philox'},
    'numpy.random._sfc64': {'SFC64'},
    'pandas._libs.arrays': {'__pyx_unpickle_NDArrayBacked'},
    'pandas._libs.internals': {'_unpickle_block'},
    'pandas.core.internals.managers': {'BlockManager'},
    'pandas': {'StringDtype'},
    'pandas.core.arrays.string_': {'StringDtype'},
    'pandas.core.indexes.base': {'_new_Index'},
    'sklearn.tree._tree': {'Tree'},
    'sklearn.neighbors._kd_tree': {'KDTree', 'KDTree32', 'KDTree64', 'newObj'},
    'sklearn.neighbors._ball_tree': {'BallTree', 'BallTree32', 'BallTree64', 'newObj'},
    'sklearn.metrics._dist_metrics': {'BrayCurtisDistance32', 'BrayCurtisDistance64', 'CanberraDistance32',
        'CanberraDistance64', 'ChebyshevDistance32', 'ChebyshevDistance64', 'EuclideanDistance32',
        'EuclideanDistance64', 'HammingDistance32', 'HammingDistance64', 'HaversineDistance32',
        'HaversineDistance64', 'MahalanobisDistance32', 'MahalanobisDistance64', 'ManhattanDistance32',
        'ManhattanDistance64', 'MinkowskiDistance32', 'MinkowskiDistance64', 'SEuclideanDistance32',
        'SEuclideanDistance64', 'newObj'},
    'sklearn.linear_model._sgd_fast': {'EpsilonInsensitive', 'Hinge', 'ModifiedHuber',
        'SquaredEpsilonInsensitive', 'SquaredHinge'},
    'sklearn._loss._loss': {'CyAbsoluteError', 'CyExponentialLoss', 'CyHalfBinomialLoss', 'CyHalfGammaLoss',
        'CyHalfMultinomialLoss', 'CyHalfPoissonLoss', 'CyHalfSquaredError', 'CyHalfTweedieLoss',
        'CyHalfTweedieLossIdentity', 'CyHuberLoss', 'CyPinballLoss'},
    '_loss': {'CyAbsoluteError', 'CyExponentialLoss', 'CyHalfBinomialLoss', 'CyHalfGammaLoss',
        'CyHalfMultinomialLoss', 'CyHalfPoissonLoss', 'CyHalfSquaredError', 'CyHalfTweedieLoss',
        'CyHalfTweedieLossIdentity', 'CyHuberLoss', 'CyPinballLoss'},
    'sklearn._loss.link': {'HalfLogitLink', 'IdentityLink', 'Interval', 'LogLink', 'LogitLink',
        'MultinomialLogit'},
    'sklearn.feature_selection._univariate_selection': {'chi2', 'f_classif', 'f_regression'},
    'sklearn.cluster._kmeans': {'_kmeans_single_elkan', '_kmeans_single_lloyd'},
}
for modulo, nomes in MAIS_CONHECIDAS.items():
    CONHECIDAS.setdefault(modulo, set()).update(nomes)

# Classes que só podem ser REMONTADAS (criar vazia e preencher). Chamar uma delas é suspeito.
SO_REMONTAR = {
    'uuid': {'UUID'},
    'sklearn._loss.loss': {'AbsoluteError', 'ExponentialLoss', 'HalfBinomialLoss', 'HalfGammaLoss',
        'HalfMultinomialLoss', 'HalfPoissonLoss', 'HalfSquaredError', 'HalfTweedieLoss',
        'HalfTweedieLossIdentity', 'HuberLoss', 'PinballLoss'},
    'sklearn.gaussian_process.kernels': {'CompoundKernel', 'ConstantKernel', 'DotProduct', 'ExpSineSquared',
        'Exponentiation', 'Hyperparameter', 'Matern', 'PairwiseKernel', 'Product', 'RBF', 'RationalQuadratic',
        'Sum', 'WhiteKernel'},
    'sklearn.gaussian_process._gpc': {'_BinaryGaussianProcessClassifierLaplace'},
    'sklearn.cluster._birch': {'_CFNode', '_CFSubcluster'},
    'sklearn.cluster._bisect_k_means': {'_BisectingTree'},
    'sklearn.ensemble._hist_gradient_boosting.binning': {'_BinMapper'},
    'sklearn.ensemble._hist_gradient_boosting.predictor': {'TreePredictor'},
    'scipy.interpolate._bsplines': {'BSpline', '_BSpline'},
    'pandas': {'DataFrame', 'Index', 'RangeIndex', 'Series'},
    'pandas.core.frame': {'DataFrame'},
    'pandas.core.series': {'Series'},
    'pandas.core.indexes.base': {'Index'},
    'pandas.core.indexes.range': {'RangeIndex'},
    'pandas.core.indexes.datetimes': {'DatetimeIndex'},
    'pandas.core.internals.managers': {'SingleBlockManager'},
    'pandas.core.arrays.datetimes': {'DatetimeArray'},
    'pandas.arrays': {'DatetimeArray', 'StringArray'},
}
# Funções conhecidas que recebem uma classe para remontar.
REMONTADORAS = {'copyreg._reconstructor', 'pandas.core.indexes.base._new_Index',
                'pandas._libs.arrays.__pyx_unpickle_NDArrayBacked'}


def aprende_sklearn():
    """Pega na biblioteca instalada a lista exata de modelos públicos do scikit-learn."""
    try:
        from sklearn.utils import all_estimators
    except ImportError:
        return 0
    modelos = all_estimators()
    for _, classe in modelos:
        SO_REMONTAR.setdefault(classe.__module__, set()).add(classe.__name__)
    return len(modelos)


# Módulos que mexem no computador, na internet ou rodam código.
MODULOS_PERIGOSOS = {'os', 'posix', 'nt', 'subprocess', 'sys', 'socket', 'shutil', 'pty', 'runpy',
                     'importlib', 'ctypes', 'webbrowser', 'requests', 'urllib', 'http', 'ftplib',
                     'smtplib', 'code', 'codeop', 'pdb', 'multiprocessing', 'signal', 'pip'}
FUNCOES_PERIGOSAS = {'eval', 'exec', 'compile', 'open', 'getattr', 'setattr', '__import__',
                     'globals', 'locals', 'vars', 'breakpoint', 'input'}

MARCA, NAO_SEI = object(), object()                   # NAO_SEI = valor que não dá para saber sem abrir


class Peca(str):
    """Nome de algo que o arquivo manda importar, como posix.system."""


def julga(modulo, nome):
    if not isinstance(modulo, str) or not isinstance(nome, str):
        return 'SUSPEITO', 'importa algo com o nome escondido'
    alvo = f'{modulo}.{nome}'
    if nome in CONHECIDAS.get(modulo, ()):
        return 'SEGURO', alvo
    if nome in SO_REMONTAR.get(modulo, ()):
        return 'CLASSE', alvo
    if modulo.split('.')[0] in MODULOS_PERIGOSOS or (
            modulo in ('builtins', '__builtin__') and nome.split('.')[0] in FUNCOES_PERIGOSAS):
        return 'PERIGOSO', f'importa {alvo}'
    return 'SUSPEITO', f'importa {alvo}, que não está na lista de peças conhecidas'


def mostra(v):
    if v is NAO_SEI or v is MARCA:
        return '?'
    if isinstance(v, tuple):
        return ', '.join(mostra(x) for x in v)
    return str(v) if isinstance(v, Peca) else repr(v)[:60]


def le_pickle(dados):
    """Lê as instruções uma a uma, sem executar. Devolve (veredito, motivos)."""
    achados, pilha, memo, fim = [], [], {}, None

    def tira():
        return pilha.pop() if pilha else NAO_SEI

    def ate_a_marca():
        itens = []
        while pilha:
            v = pilha.pop()
            if v is MARCA:
                break
            itens.append(v)
        return itens[::-1]

    def confere(v, onde):
        """Uma classe de SO_REMONTAR não pode ser usada de outro jeito."""
        if isinstance(v, tuple):
            for x in v:
                confere(x, onde)
        elif isinstance(v, Peca) and julga(*v.rsplit('.', 1))[0] == 'CLASSE':
            achados.append(('SUSPEITO', f'usa {v} {onde}'))

    def importa(modulo, nome):
        achado = julga(modulo, nome)
        if achado[0] != 'CLASSE':                     # CLASSE é conferida na hora do uso
            achados.append(achado)
        return Peca(f'{mostra(modulo)}.{mostra(nome)}'.replace("'", ''))

    try:
        for op, arg, pos in pickletools.genops(dados):
            n = op.name
            if n == 'STOP':
                fim = pos + 1
            elif n == 'MARK':
                pilha.append(MARCA)
            elif n == 'GLOBAL':
                pilha.append(importa(*arg.split(' ', 1)))
            elif n == 'INST':
                ate_a_marca()
                importa(*arg.split(' ', 1))
                pilha.append(NAO_SEI)
            elif n == 'STACK_GLOBAL':
                nome, modulo = tira(), tira()
                pilha.append(importa(modulo, nome))
            elif n in ('EXT1', 'EXT2', 'EXT4'):
                achados.append(('SUSPEITO', 'usa um atalho que esconde o nome importado'))
                pilha.append(NAO_SEI)
            elif n in ('PUT', 'BINPUT', 'LONG_BINPUT', 'MEMOIZE'):
                memo[len(memo) if n == 'MEMOIZE' else arg] = pilha[-1] if pilha else NAO_SEI
            elif n in ('GET', 'BINGET', 'LONG_BINGET'):
                pilha.append(memo.get(arg, NAO_SEI))
            elif n == 'DUP':
                pilha.append(pilha[-1] if pilha else NAO_SEI)
            elif n == 'EMPTY_TUPLE':
                pilha.append(())
            elif n in ('TUPLE1', 'TUPLE2', 'TUPLE3'):
                pilha.append(tuple([tira() for _ in range(int(n[-1]))][::-1]))
            elif n == 'TUPLE':
                pilha.append(tuple(ate_a_marca()))
            elif n == 'REDUCE':
                args, funcao = tira(), tira()
                if not isinstance(funcao, Peca):
                    achados.append(('SUSPEITO', 'ao abrir, chamaria algo que não consegui identificar'))
                elif julga(*funcao.rsplit('.', 1))[0] != 'SEGURO':
                    achados.append(('SUSPEITO', f'ao abrir, executaria {funcao}({mostra(args)})'))
                elif funcao in REMONTADORAS and isinstance(args, tuple):
                    confere(args[1:], 'fora do lugar')  # o primeiro argumento é a classe a remontar
                    if not args or not isinstance(args[0], Peca):
                        achados.append(('SUSPEITO', 'remontaria uma classe que não consegui identificar'))
                else:
                    confere(args, 'como argumento')
                pilha.append(NAO_SEI)
            elif n in ('NEWOBJ', 'NEWOBJ_EX'):        # remonta: cria o objeto vazio, sem chamar a classe
                extras = [tira() for _ in range(2 if n == 'NEWOBJ_EX' else 1)]
                classe = tira()
                if not isinstance(classe, Peca):
                    achados.append(('SUSPEITO', 'remontaria uma classe que não consegui identificar'))
                elif julga(*classe.rsplit('.', 1))[0] == 'CLASSE' and extras != [()]:
                    achados.append(('SUSPEITO', f'remontaria {classe} com argumentos'))
                pilha.append(NAO_SEI)
            elif n == 'BUILD':                        # preenche o objeto que está no topo
                confere(tira(), 'como dado')
                if pilha and isinstance(pilha[-1], Peca):
                    achados.append(('SUSPEITO', f'alteraria a própria peça {pilha[-1]}'))
            else:                                     # as outras instruções só montam dados
                antes = op.stack_before
                if pickletools.markobject in antes:
                    confere(tuple(ate_a_marca()), 'como dado')
                    antes = antes[:antes.index(pickletools.markobject)]
                for _ in antes:
                    confere(tira(), 'como dado')
                constante = not op.stack_before and isinstance(arg, (str, int, float, bytes))
                pilha += [arg if constante else NAO_SEI] * len(op.stack_after)
    except Exception as erro:
        achados.append(('SUSPEITO', f'arquivo estragado ou fora do padrão ({type(erro).__name__})'))
    if fim is not None and fim < len(dados):
        achados.append(('SUSPEITO', f'tem {len(dados) - fim} bytes sobrando depois do fim'))
    return resume(achados)


def resume(achados):
    veredito = max((v for v, _ in achados), key=NOTA.get, default='SEGURO')
    motivos = list(dict.fromkeys(m for v, m in achados if v != 'SEGURO'))
    return veredito, motivos or ['só peças conhecidas']


def examina_modelo(caminho, limite_mb=1000):
    """Examina .pkl e .pt sem abrir com pickle. Na dúvida, nunca responde SEGURO."""
    try:
        na_memoria = isinstance(caminho, io.BytesIO)
        if na_memoria:
            eh_zip = caminho.getvalue()[:4] == b'PK\x03\x04'
        else:
            with open(caminho, 'rb') as f:
                eh_zip = f.read(4) == b'PK\x03\x04'
        if eh_zip:                                    # .pt e .pth do PyTorch são um zip com pickle dentro
            achados = []
            with zipfile.ZipFile(caminho) as z:
                nomes = z.namelist()
                internos = [i for i in z.infolist() if i.filename.lower().endswith('.pkl')]
                if not internos:
                    achados.append(('SUSPEITO', 'é um zip sem pickle conhecido dentro'))
                if any('/code/' in '/' + n for n in nomes):
                    achados.append(('SUSPEITO', 'traz código TorchScript dentro'))
                for i in internos:
                    if i.file_size > limite_mb * 1e6:
                        achados.append(('SUSPEITO', 'pickle interno grande demais para examinar'))
                        continue
                    v, motivos = le_pickle(z.read(i))
                    achados += [(v, m) for m in motivos]
            return resume(achados)
        if os.path.getsize(caminho) > limite_mb * 1e6:
            return 'SUSPEITO', ['grande demais para examinar']
        with open(caminho, 'rb') as f:
            return le_pickle(f.read())
    except Exception as erro:
        return 'SUSPEITO', [f'não consegui ler ({type(erro).__name__})']


# ==================== PARTE 3: UMA PORTA DE ENTRADA SÓ ====================
FAMOSOS = set('''
@allurereport/plugin-progress @alwaysmeticulous/cli @amaster-ai/pi-image-gen @ampcode/cli @angular/cli @angular/core
@antv/path-util @applitools/driver @arethetypeswrong/cli @asyncapi/cli @aws-amplify/cli @aws-sdk/eventstream-handler-node
@babel/core @babel/parser @bakers-build/addon-remote-drupal @biomejs/biome @bufbuild/buf @canvas/image @carbon/feature-flags
@chakra-ui/image @contrast/fn-inspect @csstools/postcss-alpha-function @csstools/selector-resolve-nested @cubejs-backend/native
@datadog/mobile-react-native @datadog/native-metrics @daypicker/react @depot/cli @discordjs/opus @emmetio/stream-reader
@emotion/react @event-calendar/core @expo/downloader @factory/cli @ffmpeg-installer/ffmpeg @ffprobe-installer/ffprobe
@firebase/util @gjsify/http @go-task/cli @grpc/grpc-js @hapi/wreck @hubspot/mcp-server @ipld/dag-json @jsonjoy-com/util
@libsql/linux-x64-gnu @loghq/stacks @medusajs/file-s3 @mongodb-js/zstd @muhammara/native @mui/material @mui/x-telemetry
@napi-rs/canvas @nestjs/common @nestjs/core @newrelic/native-metrics @next/safe-image-optimization @node-rs/argon2
@open-draft/until @openclaw/fs-safe-linux-x64-gnu @parcel/watcher @playwright/test @pollyjs/node-server @prisma/engines
@pulumi/docker-build @qvac/embed-llamacpp @redocly/ajv @reduxjs/toolkit @resvg/resvg-js-linux-arm64-musl @rollup/stream
@rtinternal/java @schedule-x/event-modal @segment/analytics-node @sentry-internal/node-cpu-profiler @sentry/cli
@sentry/esbuild-plugin @sentry/node @sentry/node-cpu-profiler @sentry/profiling-node @sentry/react-native @serialport/bindings-cpp
@sindresorhus/merge-streams @smithy/util-stream-node @stoprocent/bluetooth-hci-socket @stripe/stripe-terminal-react-native
@styled-system/css @swc/core @tailwindcss/oxide-linux-x64-gnu @tanstack/react-query @tensorflow/tfjs-node @texel/color
@tsconfig/react-native @types/chai-string @types/node @types/react-event-listener @types/sm-crypto @types/timezoned-date
@types/webpack-bundle-analyzer @typescript-eslint/parser @umijs/case-sensitive-paths-webpack-plugin @v-c/image @vercel/vc-native
@visulima/secret-scanner-binding-linux-x64-gnu @vscode/native-watchdog @vscode/ripgrep @vscode/sqlite3 @web/dev-server-rollup
abort-controller absl-py acorn agate agent-base aiofiles aiosignal ajv alabaster alembic amqp aniso8601 annotated-types
another-json ansi-bgmagenta ansi-colors ansi-styles ansible-lint anyio anytree appdirs appium-uiautomator2-server apscheduler
argcomplete argon2 argon2-cffi argparse arib-b25-stream-test array-foreach arrify arrow asap asgiref asn1crypto astor astroid
asttokens async async-limiter async-timeout atomicwrites attrs audio-type audioread autopep8 autoprefixer ava axios azure-core
azure-identity babel-core babel-loader babel-polyfill backbone backcall backoff backports-zoneinfo bcrypt beartype beautifulsoup4
big-js billiard bindings bitarray black bleach blinker bluebird bluebird-retry bn-js body-parser boltons bootstrap boto3 bottle
boxen braces breathe browserify bson buffer bufferutil bunyan bytes c8 cacheable-request cachecontrol cached-property cachetools
cairosvg camelcase canvas canvas-prebuilt cbor-extract cbor2 celery cerberus certifi cffi chai chalk chameleon chardet
charset-normalizer cheerio cherrypy chokidar chromedriver classcat classnames classnames-loader clean-css cli-table3 click
click-plugins cligj clone cloudpickle clsx cmd2 co codemirror-formatting color colorama colorette colorlog colors commander
commitizen commonmark compression concurrently config configparser confluent-kafka connect connect-redis consola constantly
consumable-stream contextlib2 cookie cookie-parser cookie-signature copy-webpack-plugin core-js core-js-bundle core-js-pure cors
cosmiconfig coverage cpu-features cron croniter cross-env cross-spawn crypto-js cryptography css-loader cssselect cssselect2
cwebp-bin cycler cypress cython cytoolz d3 daphne data-uri-to-buffer databases datasette date-fns dateparser dayjs deasync debug
decamelize decorator dedent deepdiff deepmerge defusedxml del delegated-events depd deprecated detect-libc diff dill dirtyjson
discord-js diskcache distlib django-cors-headers django-extensions django-filter django-redis django-storages djangorestframework
dnspython docker docopt docutils docutils-stubs dompurify dot-prop dotenv dparse dtrace-provider dulwich duplexify durationpy
easy-table ecdsa edgedriver editables editdistance ejs ejs-lint elastic-transport elasticsearch electron electron-builder
electron-chromedriver electron-installer-debian electron-rebuild electron-store elliptic ember-cli-version-checker emoji
emoji-regex engine-io entrypoints enum34 es5-ext es6-promise esbuild escodegen eslint eslint-plugin-react eslint-plugin-react-dom
eslint-snapshot-test esprima estraverse et-xmlfile etag event-stream eventemitter3 eventlet eventsource-parser exceptiongroup
execa execall execnet executing exit-hook express express-session extend fabric factory-boy faker falcon farmhash farmhash-modern
fast-deep-equal fast-glob fastapi fastavro fastcore fasteners fastify feedparser ffi-napi ffmpeg-static figures filelock
filepond-plugin-image-resize finalhandler fire flake8 flask flask-caching flask-cors flask-login flask-migrate flask-restful
flask-sqlalchemy flask-wtf flatbuffers flatted flit-core folium follow-redirects form-data fpdf freezegun frozenlist fs-extra
fsevents fsspec ftfy funcy futures geckodriver genshi geopy gifsicle git-win gitdb gitpython glob globby glom google-api-core
google-auth got graceful-fs graphene graphql-core graphviz greenlet growthbook grpc grunt gulp gunicorn h11 h2 handlebars hapi
hasha hatchling helmet heroui-native-pro highlight-js hiredis hoek html-webpack-plugin html5lib http-proxy httpcore httplib2
httptools httpx huggingface-hub hugo-bin humanize husky hyperlink hypothesis i18next ibm-db iconv iconv-lite identify idna
image-js imageio imagesize immer importlib-metadata importlib-resources inflect inflection inherits ini iniconfig inquirer
install-artifact-from-github instant-cli integer invoke iohook ip ipaddress ipykernel ipython-genutils is-odd is-promise isodate
isomorphic-fetch isort istanbul itsdangerous jaraco-classes jaraco-context java jeepney jellyfish jest jest-preview jinja2
jmespath joblib joi jpegtran-bin jquery js-yaml jsdom json5 jsonfile jsonlines jsonpatch jsonpickle jsonpointer jsonschema
jsonwebtoken jszip jupyter-client jupyter-core karma kazoo keccak kerberos keyring keytar kiwisolver knex koa koa-router koffi
kombu langdetect langium lark lazy-object-proxy ldap3 left-pad lefthook lerna less level leveldown leveldown-hyper levenshtein
libcst libpq libsodium-wrappers lightningcss line-profiler lint-staged llvmlite lmdb load-yaml-file localtunnel locket lockfile
lodash lodash-merge lodash-reevaluate log loguru lru-cache luigi lxml-html-clean lz4 magic-string makefun mako markdown
markdown-it-py marked markupsafe marshmallow match-stream matplotlib-inline mccabe mdurl memlab memoizee memory-profiler mergedeep
meson-python micromatch microtime mime minimist minipass mistune mitt mkdirp ml-array-median mocha mock moment mongodb
mongodb-client-encryption mongodb-memory-server mongodb-memory-server-global mongoose monotonic more-itertools morgan mozjpeg
mpmath ms msal msgpack msgpackr-extract msw multer multidict multiprocess munch mypy-extensions mysql mysql2 mysqlclient nan
nanoid native-watchdog nativescript natsort nbclient nbconvert nbformat nest-asyncio nestjs-pino netaddr netifaces netlify-cli
networkx next-build-id ng2-file-upload nice-napi nock node-datachannel node-expat node-fetch node-forge node-gyp node-libcurl
node-notifier node-pre-gyp node-sass node-telegram-bot-api nodeenv nodejs-snowflake nodemailer nodemon nose nose2 npm-check
npm-run-all nw nx nyc oauthlib object-assign objection oclif odbc odfpy open opencollective-postinstall openpyxl opt-einsum
optipng-bin ora oracledb outcome overrides p-limit packaging parameterized paramiko parcel parse parse-server parse5 parso partd
passlib passport paste patch-package path-to-regexp pathlib2 pathspec patsy pbr pdfkit pdm-backend peewee pendulum pep517 petl
pexpect pg pg-native phantomjs-prebuilt phin picocolors picomatch pika pino pinst pkg pkginfo platformdirs playwright pluggy
plumbum ply pm2 pngquant-bin pnpm poetry-core pofile-ts polib pony portalocker posix postcss postcss-discard-comments
postinstall-postinstall pouchdb pouchdb-node pre-commit preact preact-render-to-string prebuild-install prettier prettytable
priority prisma progress-stream prometheus-client promirepl promise promise-each prompt-toolkit prop-types propcache protagonist
proto-plus protobuf protobufjs protractor ps-list psutil psycopg2 ptyprocess publicsuffix2 pug puppeteer puppeteer-core pure-eval
pyaml pyasn1 pyasn1-modules pybind11 pycodestyle pycparser pycryptodome pydantic pydantic-core pydocstyle pydot pyfiglet pyflakes
pyhcl pyinotify pyjwt pykerberos pylint pylru pymongo pymssql pymysql pynput pyopenssl pyotp pyparsing pypdf2 pyperclip
pyproject-hooks pyrfc3339 pyrsistent pyserial pysocks pytest pytest-asyncio pytest-cov pytest-django pytest-mock pytest-timeout
pytest-xdist python-barcode python-daemon python-dateutil python-decouple python-dotenv python-editor python-gitlab
python-http-client python-json-logger python-magic python-memcached python-multipart python-slugify pytz pytz-deprecation-shim
pyusb pyyaml pyzmq qrcode qs questionary race-signal raf ramda rapidfuzz rate-limiter-flexible ratelimit raven raw-body rc-util
re2 react react-compiler-runtime react-dom react-inner-image-zoom react-intl react-is react-native-android-widget
react-native-elements react-native-enriched-markdown react-native-gesture-handler react-native-image-pan-zoom react-native-shake
read-all-stream readable-stream readchar readme-renderer recommonmark redis redis-memory-server redux ref-napi regex request
requests requests-aws4auth requests-file requests-mock requests-oauthlib requests-toolbelt resend-cli resolvelib responses restify
retrying rfc3986 rich rich-argparse rimraf robotjs rollup routes rsa ruamel-yaml rxjs rxjs-compat s3transfer sanic sass
sass-embedded scandir schedule scikit-build scramp scrypt seaborn secp256k1 secretstorage segfault-handler semantic-release semver
send send2trash sendgrid sentry-sdk sequelize sequelize-cli serialport serve-static service-identity setproctitle setuptools
setuptools-rust setuptools-scm sgmllib3k sh shapely sharp shellingham shelljs shelljs-nodecli simple-git-hooks simplejson simpy
sinon six slack-sdk smart-open smmap snappy sniffio snowballstemmer socket-io sockjs sodium sortedcontainers soupsieve spawn-sync
speaker spectron sql-escape-string sqlalchemy-utils sqlite-vec-linux-x64 sqlite-vec-windows-x64 sqlite3 sqlparse squeak srcset
sse4-crc32 ssh2 sshpubkeys sshtunnel stack-data starlette steamworks-ffi-node strapi string-width strip-ansi stripe structlog
style-loader styled-components superagent supertest supervisor supports-color svelte svelte-language-server swc-loader sweetalert2
swiper synchronous-promise tablib tabulate tap tape tar tblib telegraf tenacity termcolor terminado terser testfixtures testtools
text-unidecode textdistance threadpoolctl thrift through2 tiny-secp256k1 tinycss2 tinydb tldextract tldjs toml tomli tomlkit toolz
toposort tornado tox tqdm traitlets tree-kill tree-sitter tree-sitter-cli tree-sitter-json trio trove-classifiers
truncate-utf8-bytes ts-node tslib tsx ttf2woff2 turbo turbo-stream tweepy twilio twisted-iocpsupport txaio typeguard typer
typescript typing-extensions typing-inspect tzlocal uglify-js uiohook-napi underscore unidecode unix-dgram unrs-resolver untangle
uritemplate urllib3 ursa-optional urwid usb usb-detection utf-8-validate util-okam uuid uvicorn uws v8-profiler-next validate-js
validator validators vcrpy vine virtualenv vite voluptuous vue vue-demi vue-router waitress wasm-dce watchdog watchpack wcwidth wd
weak-napi web3 webcolors webencodings webob webpack websocket websocket-client websockets werkzeug wheel which whitenoise
widgetsnbextension winston workerd wrap-ansi wrapt wrtc ws wsproto wtforms x509 xattr xlrd xlsxwriter xlwt xml2js xmlhttprequest
xmlschema xmltodict xxhash yamllint yappi yargs yarl yarn yarn-deduplicate yup zipp zlib-sync zod zope-interface zopfli-node
zstandard zx
'''.split())
FINAIS_DE_MODELO = ('.pkl', '.pickle', '.joblib', '.pt', '.pth', '.ckpt', '.bin')
COMECO_DE_MODELO = (b'\x80', b'PK\x03\x04')                       # pickle moderno e zip do PyTorch
prepara_modelos = functools.lru_cache(maxsize=1)(aprende_sklearn)


def arquivos_de(caminho):
    """Dá (nome, tamanho, função que lê) de cada arquivo de um zip ou tar, sem gravar nada."""
    if zipfile.is_zipfile(caminho):
        with zipfile.ZipFile(caminho) as z:
            for i in z.infolist():
                yield i.filename, i.file_size, lambda: z.read(i)
    else:
        with tarfile.open(caminho) as t:
            for i in t:
                if i.isfile():
                    yield i.name, i.size, lambda: t.extractfile(i).read()


def eh_pacote(caminho):
    """Um zip pode ser modelo do PyTorch ou pacote. Decide pelo que há dentro."""
    if caminho.lower().endswith(('.whl', '.tgz', '.tar.gz', '.tar.bz2', '.tar.xz')):
        return True
    if not zipfile.is_zipfile(caminho) or caminho.lower().endswith(FINAIS_DE_MODELO):
        return False
    with zipfile.ZipFile(caminho) as z:
        return any(os.path.basename(n) in ('setup.py', 'pyproject.toml', 'package.json', 'PKG-INFO', 'METADATA') for n in z.namelist())


def modelos_dentro(caminho):
    """Acha modelos guardados dentro de um pacote e examina cada um."""
    achados, total = [], 0
    for nome, tamanho, le in arquivos_de(caminho):
        if not nome.lower().endswith(FINAIS_DE_MODELO) or IGNORA.search(nome):
            continue
        total += tamanho
        if total > LIMITE_TOTAL:
            achados.append(('SUSPEITO', f'{nome}: modelos grandes demais para examinar'))
            break
        dados = le()
        if not dados.startswith(COMECO_DE_MODELO) and not nome.lower().endswith(('.pkl', '.pickle', '.joblib')):
            continue                                                 # .pt, .pth e .bin também são usados para outras coisas
        prepara_modelos()
        if dados.startswith(b'PK\x03\x04'):
            veredito, motivos = examina_modelo(io.BytesIO(dados))
        else:
            veredito, motivos = le_pickle(dados)
        if veredito != 'SEGURO':
            achados += [(veredito, f'{nome}: modelo dentro do pacote, {m}') for m in motivos]
    return achados


def examina(caminho, nome=None, famosos=FAMOSOS):
    """Examina um modelo ou um pacote. Devolve (veredito, motivos)."""
    caminho = str(caminho)
    try:
        pacote = eh_pacote(caminho)
    except Exception as erro:
        return 'SUSPEITO', [f'não consegui ler ({type(erro).__name__})']
    if not pacote:
        prepara_modelos()
        return examina_modelo(caminho)
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        nome = nome or re.split(r'-v?\d', re.sub(r'\.(whl|tgz|zip|tar\.\w+)$', '', os.path.basename(caminho)))[0]
        veredito, motivos = examina_pacote(caminho, nome, famosos)
    try:
        dentro = modelos_dentro(caminho)
    except Exception as erro:
        dentro = [('SUSPEITO', f'não consegui ler os modelos de dentro ({type(erro).__name__})')]
    if dentro:
        veredito = max([veredito, *(v for v, _ in dentro)], key=NOTA.get)
        motivos = [m for m in motivos if m != 'nada fora do comum'] + [m for _, m in dentro]
    return veredito, motivos


def linha_de_comando(caminhos):
    pior = 0
    for c in caminhos:
        veredito, motivos = examina(c)
        pior = max(pior, NOTA[veredito])
        print(f'{veredito:9} {c}')
        for m in motivos[:10]:
            print('          -', m)
    return 1 if pior >= NOTA['SUSPEITO'] else 0


if __name__ == '__main__':
    sys.exit(linha_de_comando(sys.argv[1:]))
