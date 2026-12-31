import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
// Ícone aprovado: gera os PNGs Android de res/android/icon-data.json
// (o build copia res/android/*.png; assim o APK usa o ícone novo).
// Inclui legacy (src), foreground/background do adaptativo (API 26+, o que
// o launcher moderno mostra — sem isso ele cai no legacy mascarado/antigo)
// e o redondo (roundIcon). O workflow declara os três no config.xml.
// 2.2.3: recurso renomeado ic_launcher -> ic_launcher_kmz (+_round,
// _foreground, _background; adaptativo também no ic_launcher_kmz, não só
// no round) para o launcher reler o ícone sem cache do nome antigo.
{
  const data = JSON.parse(fs.readFileSync(new URL('../res/android/icon-data.json', import.meta.url), 'utf8'));
  for (const [name, b64] of Object.entries(data)) {
    fs.writeFileSync(new URL('../res/android/' + name, import.meta.url), Buffer.from(b64, 'base64'));
  }
  const dens = [['ldpi',36,81],['mdpi',48,108],['hdpi',72,162],['xhdpi',96,216],['xxhdpi',144,324],['xxxhdpi',192,432]];
  for (const [d, legacy, adapt] of dens) {
    for (const [name, size] of [[`icon-${legacy}-${d}.png`, legacy],
                                [`icon-foreground-${adapt}-${d}.png`, adapt],
                                [`icon-background-${adapt}-${d}.png`, adapt],
                                [`icon-round-${legacy}-${d}.png`, legacy]]) {
      assert.ok(data[name], 'icon-data.json sem ' + name);
      const png = Buffer.from(data[name], 'base64');
      assert.equal(png.readUInt32BE(16), size, name + ' largura');
      assert.equal(png.readUInt32BE(20), size, name + ' altura');
    }
  }
  // Foreground adaptativo gerado do WebP aprovado recortado no livro verde
  // (sem padding duplo): o PNG 432 precisa ser bem maior que um icone vazio
  // e diferente do legacy; o workflow precisa decodificar icon-data.json.
  assert.ok(Buffer.from(data['icon-foreground-432-xxxhdpi.png'], 'base64').length > 20000,
    'foreground 432 pequeno demais (padding duplo?)');
  assert.notEqual(data['icon-foreground-432-xxxhdpi.png'], data['icon-512.png']);
  for (const f of ['ic_launcher_kmz.xml', 'ic_launcher_kmz_round.xml']) {
    const xml = fs.readFileSync(new URL('../res/android/' + f, import.meta.url), 'utf8');
    for (const s of ['<adaptive-icon', '@mipmap/ic_launcher_kmz_foreground', '@mipmap/ic_launcher_kmz_background'])
      assert.ok(xml.includes(s), f + ' sem ' + s);
    assert.doesNotMatch(xml, /@mipmap\/ic_launcher(?!_kmz)/, f + ' ainda referencia ic_launcher antigo');
  }
  assert.ok(!fs.existsSync(new URL('../res/android/icon_round.xml', import.meta.url)),
    'icon_round.xml antigo ainda existe (renomeado p/ ic_launcher_kmz_round.xml)');
}
const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
assert.match(html, /Versão 2\.2\.4/);
assert.doesNotMatch(html, /Versão 2\.2\.[0123]/);
assert.match(html, /data-copy="keyInput"[^>]*>Copiar chave/);
assert.match(html, /data-share="keyInput"[^>]*>Compartilhar chave/);
const script = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m=>m[1]).find(x=>x.includes('KMZ_PREFIX'));
const sandbox = { module: { exports: {} }, console, TextEncoder, TextDecoder, crypto: globalThis.crypto, btoa, atob };
vm.runInNewContext(script, sandbox);
const api = sandbox.module.exports;
const cipher = await api.encryptText('segredo', 'senha-forte-teste');
assert.equal((await api.decryptText(cipher, 'senha-forte-teste')).text, 'segredo');
await assert.rejects(() => api.decryptText(cipher, 'senha-errada'), /chave errada/);
const large = 'KMZ '.repeat(50000);
const largeCipher = await api.encryptText(large, 'senha-forte-teste');
assert.equal((await api.decryptText(largeCipher, 'senha-forte-teste')).text, large);
const entries = [{ id: '1', createdAt: '2026-12-24T22:00:00.000Z', text: 'nota local' }];
const diary = await api.encryptDiary(entries, 'senha-bloco');
assert.equal(JSON.stringify(await api.decryptDiary(diary, 'senha-bloco')), JSON.stringify(entries));
await assert.rejects(() => api.decryptDiary(diary, 'outra-senha'), /chave errada/);

// Varredura 2026-12-25: regressões
const unicode = 'ação 🚀 ñandú — linha1\nlinha2\tfim';
const unicodeCipher = await api.encryptText(unicode, 'senha-forte-teste');
assert.equal((await api.decryptText(unicodeCipher, 'senha-forte-teste')).text, unicode);
// colagem com quebras de linha/espaços (WhatsApp quebra códigos longos)
const wrapped = '  ' + unicodeCipher.slice(0, 40) + '\n' + unicodeCipher.slice(40, 90) + ' \r\n ' + unicodeCipher.slice(90) + '\n';
assert.equal((await api.decryptText(wrapped, 'senha-forte-teste')).text, unicode);
// código alterado não abre (autenticação GCM)
const pos = unicodeCipher.length - 6;
const tampered = unicodeCipher.slice(0, pos) + (unicodeCipher[pos] === 'a' ? 'b' : 'a') + unicodeCipher.slice(pos + 1);
await assert.rejects(() => api.decryptText(tampered, 'senha-forte-teste'), /chave errada|código/);
await assert.rejects(() => api.encryptText('', 'senha'), /Digite uma mensagem/);
await assert.rejects(() => api.encryptText('oi', ''), /chave da conversa/);
await assert.rejects(() => api.decryptText(cipher, ''), /chave da conversa/);
await assert.rejects(() => api.decryptText('KMZ2:@@@', 'senha-forte-teste'), /símbolo inválido|incompleto/);
// legado: monta um código antigo (símbolos sobre os bytes crus) e abre, inclusive com quebras
const legacyAlphabet = '∆ΩθμπΣΦΨωζξλβγα¬®©™£¢§¶¥€!@#$abcdefghijklmnopqrstuvwxyz123456789%&*';
const b64Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
const legacyEncode = (text) => [...Buffer.from(text, 'utf8').toString('base64')]
  .map((c) => legacyAlphabet[b64Alphabet.indexOf(c)]).join('');
const legacy = legacyEncode('mensagem antiga çã');
const legacyResult = await api.decryptText(legacy.slice(0, 8) + '\n' + legacy.slice(8), '');
assert.equal(legacyResult.text, 'mensagem antiga çã');
assert.equal(legacyResult.legacy, true);
// chave gerada: formato e unicidade prática
assert.match(api.generatePassphrase(), /^[A-Za-z0-9]{6}(-[A-Za-z0-9]{6}){3}$/);
assert.notEqual(api.generatePassphrase(), api.generatePassphrase());
// bloco de notas: backup que não é JSON de notas, ids duplicados e datas inválidas
const notNotes = await api.encryptText('isto não é um backup', 'senha-bloco');
await assert.rejects(() => api.decryptDiary(notNotes, 'senha-bloco'), /Backup do bloco de notas inválido/);
const messy = await api.encryptDiary([
  { id: 'a', createdAt: '2026-12-24T22:00:00.000Z', text: 'fica' },
  { id: 'a', createdAt: '2026-12-24T22:00:00.000Z', text: 'duplicada fora' },
  { id: 'b', createdAt: 'não-é-data', text: 'data inválida fora' },
  { id: '', createdAt: '2026-12-24T22:00:00.000Z', text: 'sem id fora' },
], 'senha-bloco');
assert.equal(JSON.stringify((await api.decryptDiary(messy, 'senha-bloco')).map((e) => e.text)), '["fica"]');
// linguagem e proteções de UI
assert.match(html, /Bloco de notas com criptografia/);
assert.doesNotMatch(html, /diário|diario/i);
assert.match(html, /connect-src 'none'/);
assert.match(html, /shareViaWhatsApp/);
assert.match(html, /Importar substitui o bloco de notas atual/);
assert.match(html, /Apagar esta nota de vez/);
assert.match(html, /lockDiaryNow\('Bloco de notas bloqueado/);
assert.match(html, /#diaryEditor\{position:fixed;inset:0/);
assert.match(html, /kmzsuportt1@gmail\.com/);
assert.match(html, /Kauã Mazur dos Reis/);
// Padrao KMZ 2026-12-30: temas claro/escuro/sistema + cor livre/prontas,
// previa ao vivo, contraste automatico, preferencia salva, barras/theme-color,
// modal proprio pt-BR e creditos completos. Cripto KMZ2 intocada (acima).
assert.doesNotMatch(html, /\b(confirm|alert|prompt)\s*\(/);
assert.match(html, /id="modalBackdrop"/);
assert.match(html, /role="alertdialog"/);
assert.match(html, /confirmDialog\('Apagar esta nota\?'/);
assert.match(html, /confirmDialog\('Descartar sem salvar\?'/);
assert.match(html, /confirmDialog\('Importar backup\?'/);
assert.match(html, /noticeDialog\('Não consegui salvar'/);
assert.match(html, /data-mode="claro"/);
assert.match(html, /data-mode="escuro"/);
assert.match(html, /data-mode="sistema"/);
assert.match(html, /id="corInput" type="color"/);
assert.match(html, /class="swatch" data-cor="#00ff41"/);
assert.match(html, /Prévia ao vivo/);
assert.match(html, /kmz-secure-tema-v1/);
assert.match(html, /prefers-color-scheme: dark/);
assert.match(html, /meta name="theme-color"/);
assert.match(html, /KMZSystemBars\.setColors/);
assert.match(html, /safe-area-inset-top/);
assert.match(html, /Versão 2\.2\.4/);
assert.doesNotMatch(html, /2\.2\.0/);
assert.match(fs.readFileSync(new URL('../README.md', import.meta.url), 'utf8'), /Versão: \*\*2\.2\.4\*\*/);
assert.match(html, /© 2026 Kauã Mazur dos Reis \/ KMZ/);
assert.equal(api.resolveThemeMode('claro', true), 'claro');
assert.equal(api.resolveThemeMode('escuro', false), 'escuro');
assert.equal(api.resolveThemeMode('sistema', true), 'escuro');
assert.equal(api.resolveThemeMode('sistema', false), 'claro');
assert.equal(JSON.stringify(api.normalizeThemePref({ mode: 'x', color: 'lixo' })), JSON.stringify(api.THEME_DEFAULT));
assert.equal(JSON.stringify(api.normalizeThemePref({ mode: 'claro', color: '#2563EB' })), JSON.stringify({ mode: 'claro', color: '#2563eb' }));
// contraste >= 4.5 do texto/destaque sobre todas as superficies, qualquer cor
for (const cor of ['#00ff41','#15803d','#2563eb','#7c3aed','#ea580c','#dc2626','#db2777','#0891b2','#d97706','#ffffff','#000000','#ffff00','#808080']) {
  for (const modo of ['claro','escuro']) {
    const th = api.themeFor(cor, modo);
    for (const bg of [th.bg, th.panel, th.panel2, th.input]) {
      assert.ok(api.contrastRatio(th.text, bg) >= 4.5, `text ${cor} ${modo} ${bg}`);
      assert.ok(api.contrastRatio(th.muted, bg) >= 4.5, `muted ${cor} ${modo} ${bg}`);
      assert.ok(api.contrastRatio(th.accentText, bg) >= 4.5, `accentText ${cor} ${modo} ${bg}`);
      assert.ok(api.contrastRatio(th.danger, bg) >= 4.5, `danger ${cor} ${modo} ${bg}`);
    }
    assert.ok(api.contrastRatio(th.onAccent, th.accent) >= 4.5, `onAccent ${cor} ${modo}`);
  }
}

assert.match(html, /Sem conta e sem servidor/);
assert.match(html, /whatsappCipher/);
assert.doesNotMatch(html, /https?:\/\/(?!wa\.me)/);
// Regra KMZ: nenhum splash (nem Cordova, nem próprio) e editor do bloco de notas em tela cheia.
// cordova-android embute Theme.App.SplashScreen/ic_cdv_splashscreen mesmo sem plugin:
// workflow precisa prepare + patch (tema direto, drawable removido) + compile.
assert.doesNotMatch(html, /splash/i);
const workflow = fs.readFileSync(new URL('../.github/workflows/build.yml', import.meta.url), 'utf8');
assert.doesNotMatch(workflow, /plugin add cordova-plugin-splashscreen/);
assert.doesNotMatch(workflow, /cordova build android/);
assert.match(workflow, /cordova prepare android/);
assert.match(workflow, /Theme\.Cordova\.App\.DayNight/);
assert.match(workflow, /showInitialSplashScreen\(\) \{ return false; \}/);
assert.match(workflow, /windowDisablePreview/);
assert.match(workflow, /APK sem splash Cordova OK/);
// Workflow (plugin das barras, edge-to-edge) entra pela rota do navegador:
// o GitHub App nao tem permissao de workflows (403 no push). Quando ele
// landar, estes asserts voltam a ser incondicionais. A versao NAO fica fixa
// no workflow: ele le "Versao X.Y.Z" dos Creditos do index.html (2.2.3) e o
// versionCode tem piso 24040 (acima de qualquer 2.2.2) + run number, com
// trava (assert/test) de codigo crescente e do manifesto renomeado.
if (workflow.includes('icon-data.json')) {
  assert.match(workflow, /icon-foreground-432-xxxhdpi/);
  assert.match(workflow, /roundIcon/);
  assert.match(workflow, /ic_launcher_kmz\.xml/);
  assert.match(workflow, /ic_launcher_kmz_round\.xml/);
  assert.match(workflow, /ic_launcher_kmz_foreground/);
  assert.match(workflow, /ic_launcher_kmz_background/);
  assert.match(workflow, /android:icon="@mipmap\/ic_launcher_kmz"/);
  assert.match(workflow, /android:roundIcon="@mipmap\/ic_launcher_kmz_round"/);
  assert.doesNotMatch(workflow, /@mipmap\/ic_launcher(?!_kmz)/);
  assert.doesNotMatch(workflow, /icon_round\.xml/);
}
if (workflow.includes('kmz-system-bars')) {
  assert.match(workflow, /cordova plugin add \.\.\/plugins\/kmz-system-bars/);
  assert.match(workflow, /AndroidEdgeToEdge/);
  assert.doesNotMatch(workflow, /BackgroundColor/);
  assert.doesNotMatch(workflow, /2\.2\.[012]/);
  if (workflow.includes('24040')) {
    assert.match(workflow, /24040 \+ GITHUB_RUN_NUMBER/);
    assert.match(workflow, /index\.html/);
    assert.doesNotMatch(workflow, /NAME="2\./);
    assert.doesNotMatch(workflow, /TAG="v2\./);
  }
}
const pluginXml = fs.readFileSync(new URL('../plugins/kmz-system-bars/plugin.xml', import.meta.url), 'utf8');
assert.match(pluginXml, /com\.kmz\.secure\.KMZSystemBars/);
assert.doesNotMatch(pluginXml, /treino/);
assert.match(html, /id="diaryEditor"/);
assert.match(html, /Salvar cifrado e fechar/);
assert.match(html, /lockDiaryAfterEditor/);

// Smoke da UI com DOM falso: bloquear/liberar, bloco de notas, bloquear ao salvar, apagar, limpar.
{const html2 = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const script2 = [...html2.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m=>m[1]).find(x=>x.includes('KMZ_PREFIX'));
const created = [];
class El {
  constructor(tag='div'){ this.tagName=tag; this.children=[]; this.style={}; this.dataset={};
    const classes=new Set();
    this.classList={add:c=>classes.add(c),remove:c=>classes.delete(c),
      toggle:(c,f)=>{ if(f===undefined) f=!classes.has(c); f?classes.add(c):classes.delete(c); return f; },
      contains:c=>classes.has(c)};
    this.attrs={}; this.handlers={}; this.value='';
    this.textContent=''; this.hidden=false; this.type='text'; this.disabled=false; created.push(this); }
  set innerHTML(v){ this._html=v; if(!v) this.children=[]; }
  get innerHTML(){ return this._html||''; }
  addEventListener(n,f){ (this.handlers[n] ||= []).push(f); }
  removeEventListener(n,f){ this.handlers[n]=(this.handlers[n]||[]).filter(x=>x!==f); }
  querySelector(){ return new El(); }
  async fire(n,ev={}){ for (const f of [...(this.handlers[n]||[])]) await f({currentTarget:this, preventDefault(){}, stopPropagation(){}, target:this, ...ev}); }
  setAttribute(n,v){ this.attrs[n]=v; }
  getAttribute(n){ return this.attrs[n]; }
  append(...kids){ this.children.push(...kids); }
  appendChild(k){ this.children.push(k); return k; }
  remove(){}
  focus(){}
  select(){}
  async click(){ for (const f of this.handlers.click||[]) await f({currentTarget:this, preventDefault(){}, target:this}); }
}
const byId = {};
const metaTheme = new El('meta');
const documentStub = {
  body: new El('body'),
  activeElement: null,
  documentElement: Object.assign(new El('html'), { dataset:{}, style:{ vars:{}, setProperty(k,v){ this.vars[k]=v; } } }),
  getElementById(id){ return byId[id] ||= Object.assign(new El(), {id}); },
  createElement(tag){ return new El(tag); },
  querySelector(sel){ return sel.includes('theme-color') ? metaTheme : new El(); },
  querySelectorAll(){ return []; },
  addEventListener(){},
  removeEventListener(){},
  execCommand(){ return true; },
};
for (const [tab,panel] of [['tab-messages','panel-messages'],['tab-diary','panel-diary'],['tab-appearance','panel-appearance'],['tab-credits','panel-credits']])
  documentStub.getElementById(tab).attrs['aria-controls']=panel;
documentStub.getElementById('diaryEditor').hidden = true;
documentStub.getElementById('modalBackdrop').hidden = true;
const store = new Map();
const sandbox = { module:{exports:{}}, console, TextEncoder, TextDecoder, crypto: globalThis.crypto,
  btoa, atob, document: documentStub, navigator:{}, setTimeout, clearTimeout,
  localStorage:{ getItem:k=>store.get(k)??null, setItem:(k,v)=>store.set(k,String(v)), removeItem:k=>store.delete(k) },
  confirm:()=>{ throw new Error('dialogo nativo usado'); },
  alert:(m)=>{ throw new Error('dialogo nativo usado: '+m); }, Blob, URL,
  matchMedia:()=>({ matches:true, addEventListener(){}, addListener(){} }) };
sandbox.window = sandbox;
sandbox.addEventListener = ()=>{};
vm.runInNewContext(script2, sandbox);
const $ = (id)=>documentStub.getElementById(id);
// mensagens: bloquear/liberar pela UI
$('keyInput').value='chave-ui-teste'; $('plainText').value='oi UI çã';
await $('encryptBtn').click();
assert.match($('cipherText').value, /^KMZ2:/); assert.equal($('plainText').value,'');
await $('decryptBtn').click();
assert.equal($('plainText').value,'oi UI çã');
// bloco: criar, nota tela cheia, salvar bloqueia
$('diaryPassword').value='senha-bloco-1';
await $('unlockDiary').click();
assert.equal($('diaryState').textContent,'desbloqueado');
await $('newDiaryEntry').click();
assert.equal($('diaryEditor').hidden,false);
$('diaryEditorText').value='nota secreta da UI';
await $('closeDiaryEditor').click();
assert.equal($('diaryEditor').hidden,true);
assert.equal($('diaryState').textContent,'bloqueado');
assert.equal($('diaryPassword').value,'');
const blob=[...store.values()][0]; assert.match(blob,/^KMZ2:/); assert.ok(!blob.includes('nota secreta'));
// senha errada não abre; certa abre e mostra a nota
$('diaryPassword').value='senha-errada-1'; await $('unlockDiary').click();
assert.equal($('diaryState').textContent,'bloqueado');
$('diaryPassword').value='senha-bloco-1'; await $('unlockDiary').click();
assert.equal($('diaryState').textContent,'desbloqueado');
assert.equal($('diaryCount').textContent,'1');
// tema: sistema+escuro do aparelho aplicado, cor livre salva a preferencia
assert.equal(documentStub.documentElement.dataset.theme,'escuro');
assert.equal($('themeState').textContent,'sistema · escuro');
assert.ok(metaTheme.attrs.content, 'theme-color atualizado');
$('corInput').value='#2563eb';
await $('corInput').fire('input');
assert.equal(JSON.parse(store.get('kmz-secure-tema-v1')).color,'#2563eb');
assert.equal(documentStub.documentElement.style.vars['--primary'],'#2563eb');
// apagar pelo modal proprio: cancelar mantem, confirmar apaga
const tick = () => new Promise(r=>setTimeout(r,0));
const del = created.filter(e=>e.textContent==='Apagar').at(-1);
let pending = del.click(); await tick(); await tick();
assert.equal($('modalBackdrop').hidden,false);
assert.equal($('modalTitle').textContent,'Apagar esta nota?');
await $('modalCancel').click(); await pending;
assert.equal($('diaryCount').textContent,'1');
pending = del.click(); await tick(); await tick();
assert.equal($('modalBackdrop').hidden,false);
await $('modalConfirm').click(); await pending;
assert.equal($('diaryCount').textContent,'0');
// descartar pelo modal: cancelar mantem o editor, confirmar fecha e bloqueia
await $('newDiaryEntry').click();
$('diaryEditorText').value='rascunho para descartar';
pending = $('discardDiaryEditor').click(); await tick(); await tick();
assert.equal($('modalTitle').textContent,'Descartar sem salvar?');
await $('modalCancel').click(); await pending;
assert.equal($('diaryEditor').hidden,false);
pending = $('discardDiaryEditor').click(); await tick(); await tick();
await $('modalConfirm').click(); await pending;
assert.equal($('diaryEditor').hidden,true);
assert.equal($('diaryState').textContent,'bloqueado');
// limpar tudo bloqueia o bloco também
await $('clearAll').click();
assert.equal($('diaryState').textContent,'bloqueado');
assert.equal($('keyInput').value,'');

}
console.log('KMZ Secure tests OK: KMZ2, senha errada, adulteração, unicode, colagem com quebras, legado, texto grande, bloco de notas/backup, temas claro/escuro/sistema + cor livre com contraste, modal próprio cancelar/confirmar, sem diálogos nativos, offline sem URLs externas além WhatsApp manual, smoke UI');
