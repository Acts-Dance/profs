// Appli ACTS Profs : mes cours, notation des auditions, consignes, absences des élèves, trombinoscope (chiffré).
// Aucune donnée de candidat n'est publiée : les fiches restent sur le téléphone du professeur jusqu'à l'envoi par courriel.
'use strict';
{
const PROFS=[['Lucrezia','Graham'],['Pasqualina','Graham'],['Marie','Classique'],['Adrien','Contemporain'],['Lou-Ann',''],['Emerentienne',''],['Frédéric','']];
const TECH={Graham:'Centre, souffle, travail au sol, capacité à apprendre',Classique:'Placement, coordination, barre et milieu',Contemporain:'Appuis, rapport au sol, amplitude'};
const COMMUNS=[['Variation','Mémoire, précision, musicalité'],['Improvisation','Présence, prise de risque, écriture personnelle'],['Travail en cours','Écoute, réaction aux corrections, respect']];
const LETTRES=[['A','Excellent','nettement au-dessus de l’attendu à l’entrée'],['B','Très bien','solide'],['C','Bien','niveau attendu à l’entrée'],['D','Satisfaisant','fragile, mais progresse pendant le cours'],['E','Passable','minimum pour suivre, avec un soutien important'],['F','Insuffisant','ne peut pas suivre le cours à ce stade']];
const AVIS=['Favorable','Réservé','Défavorable'];
// mots qui relèvent de la santé, de l'apparence, de l'origine ou du jugement : simple rappel, rien n'est bloqué
const EVITER=/\b(instable|fragile psychologiquement|caract[ée]riel\w*|d[ée]pressi\w*|anorexi\w*|bipolaire|malade|maladie|handicap\w*|enceinte|grossesse|grosse?s?|maigre\w*|poids|surpoids|corps de danseu\w*|musulman\w*|juif|juive|chr[ée]tien\w*|arabe|r[ée]fugi[ée]\w*|ethnie|gentil\w*)(?![\wÀ-ÿ])/i;
const jj=s=>{ const [a,m,j]=String(s).split('-'); return a&&m&&j?`${j}/${m}/${a}`:''; };
const uid=()=>'c'+Date.now().toString(36)+Math.random().toString(36).slice(2,6);
let A={c:[],sel:null};
try{ A=Object.assign(A,JSON.parse(lire('auditions')||'{}')); }catch(e){}
// une fiche envoyée depuis plus de 30 jours est effacée du téléphone
A.c=(A.c||[]).filter(c=>!c.envoi || (Date.now()-Date.parse(c.envoi))<30*864e5);
// une fiche reçue mais jamais notée disparaît 30 jours après l'audition
A.c=A.c.filter(c=>!(c.recu && c.date && !c.n.some(n=>n.v) && (Date.now()-Date.parse(c.date))>30*864e5));
let ATTENTE=null;
let stockage=true;
const garder=()=>{ try{ localStorage.setItem('acts-auditions',JSON.stringify(A)); }catch(e){ stockage=false; } };
const moi=()=>lire('prof'), nom=()=>lire('prof-nom')||moi();
const tech=()=>lire('prof-tech')||(PROFS.find(p=>p[0]===moi())||[])[1]||'';
const criteres=c=>[[c.tech||tech()||'Technique',TECH[c.tech||tech()]||'Technique du cours']].concat(COMMUNS);

/* ---------- navigation ---------- */
const NAV='<button data-v="mescours">Mes cours</button><button data-v="auditions">Auditions</button><button data-v="consignes">Consignes</button><button data-v="absenceprof">Absences</button><button data-v="trombi">Trombi</button><button data-v="semaine">Semaine</button><button data-v="almanach">Almanach</button><button data-v="reglements">Règlements</button><button data-v="contacts">Contacts</button>';
function poserNav(){ $('#nav').innerHTML=moi()?NAV:''; $('.hd h1').textContent='ACTS Profs'; $('.hd small').textContent=moi()?nom():'École de danse contemporaine de Paris';
  $$('#nav button').forEach(b=>b.onclick=()=>{ vue=b.dataset.v; aff(); }); }
// ---- accès et trombinoscope chiffrés ----
// trombi.enc contient les prénoms d'usage et les photos des élèves, chiffrés (AES-GCM) avec une clé K.
// K est elle-même chiffrée avec le code personnel de chaque prof (PBKDF2-SHA256). Le bon code ouvre K et désigne le prof.
const b64u8=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)), u8b64=u=>btoa(String.fromCharCode(...u));
let TROMBI=null, ENC=null;
async function lireEnc(){ if (ENC) return ENC; const r=await fetch('trombi.enc',{cache:'no-cache'}); if (!r.ok) throw new Error('trombi'); ENC=await r.json(); return ENC; }
async function ouvrirCle(code){ const e=await lireEnc();
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(code),'PBKDF2',false,['deriveKey']);
  const W=await crypto.subtle.deriveKey({name:'PBKDF2',salt:b64u8(e.sel),iterations:e.it,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  for (const [p,c] of Object.entries(e.cles)){ try{ const k=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64u8(c.iv),additionalData:new TextEncoder().encode(p)},W,b64u8(c.ct)); return {p,k:new Uint8Array(k)}; }catch(x){} }
  return null; }
async function ouvrirTrombi(){ const c=lire('cle'); if (!c) return false;
  try{ const e=await lireEnc(), K=await crypto.subtle.importKey('raw',b64u8(c),'AES-GCM',false,['decrypt']);
    TROMBI=JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:b64u8(e.iv)},K,b64u8(e.ct)))); return true; }
  catch(x){ return null; } } // null : clé changée par la direction → il faut retaper son code
function entrer(){ $('#m').innerHTML=`<div class="card"><h3>Bienvenue</h3><p style="margin:0">Pour utiliser l’appli, tape le code personnel que la direction de ACTS t’a donné. Tu ne le taperas qu’une fois sur ce téléphone.</p>
  <label for="pCode">Code d’accès</label><div class="ligne"><input id="pCode" type="text" autocapitalize="off" autocorrect="off" autocomplete="off" spellcheck="false" placeholder="xxxx-xxxx-xxxx"><button class="btn pri" id="pOk">Entrer</button></div>
  <p id="pErr" class="lieu" style="color:var(--rouge-txt);display:none;margin:8px 0 0"></p>
  <p class="lieu" style="margin:12px 0 0">Pas de code ? Demande-le à Frédéric.</p></div>`+pied();
  const essai=async()=>{ const err=$('#pErr'), att=+(lire('code-attente')||0), bt=$('#pOk');
    if (Date.now()<att){ err.textContent='Trop d’essais. Réessaie dans une minute.'; err.style.display='block'; return; }
    const c=$('#pCode').value.replace(/[\s\-–]/g,''); if (c.length!==12){ err.textContent='Le code a 12 caractères (tirets non comptés). Respecte majuscules et minuscules.'; err.style.display='block'; return; }
    bt.disabled=true; bt.textContent='…'; err.textContent='Vérification…'; err.style.display='block';
    let o=null; try{ o=await ouvrirCle(c); }catch(x){ err.textContent='Connexion nécessaire pour la première ouverture.'; bt.disabled=false; bt.textContent='Entrer'; return; }
    bt.disabled=false; bt.textContent='Entrer';
    if (!o){ const n=+(lire('code-rate')||0)+1; ecrire('code-rate',String(n)); if (n>=5){ ecrire('code-rate','0'); ecrire('code-attente',String(Date.now()+60000)); }
      err.textContent='Code inconnu. Vérifie chaque caractère, majuscules et minuscules comprises.'; return; }
    const p=o.p; ecrire('code-rate','0'); ecrire('cle',u8b64(o.k)); ecrire('prof',p); ecrire('prof-nom',p); ecrire('prof-tech',(PROFS.find(x=>x[0]===p)||[])[1]||'');
    await ouvrirTrombi(); poserNav(); vue=ATTENTE?'candidats':'mescours'; aff(); };
  $('#pOk').onclick=essai; $('#pCode').onkeydown=e=>{ if (e.key==='Enter') essai(); }; }
// sans clé (installation d'avant le trombinoscope) ou clé changée : on repasse une fois par l'écran du code
if (moi() && !lire('cle')){ ecrire('prof',''); ecrire('prof-nom',''); }
if (lire('cle')) ouvrirTrombi().then(ok=>{ if (ok===null){ ecrire('cle',''); ecrire('prof',''); ecrire('prof-nom',''); if (typeof D!=='undefined' && D){ poserNav(); vue='entrer'; aff(); } }
  else if (ok && typeof D!=='undefined' && D && ['trombi','absenceprof'].includes(vue)) aff(); });

/* ---------- trombinoscope ---------- */
const PROMOS_T=L=>[...new Set(L.map(e=>e.c||''))].sort();
function trombi(){ if (!TROMBI){ $('#m').innerHTML='<div class="note">Chargement du trombinoscope…</div>'+pied(); return; }
  const L=TROMBI.eleves||[];
  $('#m').innerHTML=`<h2>Trombinoscope ${esc(TROMBI.saison||'')}</h2><p class="lieu" style="margin:0 0 10px">Réservé aux professeurs de ACTS. Ne fais pas de capture d’écran et ne transmets pas ces photos.</p>`
   +PROMOS_T(L).map(pr=>`<h3 class="mois">${esc(pr)}</h3><div class="trombi">${L.filter(e=>e.c===pr).map(e=>`<figure>${e.ph?`<img src="${e.ph}" alt="">`:'<div class="sansph"></div>'}<figcaption>${esc(e.p)}</figcaption></figure>`).join('')}</div>`).join('')+pied(); }

/* ---------- mes cours ---------- */
function mesSeances(){ const cle=moi().split(' ')[0].toLowerCase(), L=[];
  for (const [l,s] of Object.entries(D.semaines||{})) (s.jours||[]).forEach((j,i)=>(j.c||[]).forEach(c=>{ if (String(c.p||'').toLowerCase().split(/[^a-zà-ÿ-]+/).includes(cle)) L.push({date:ajoute(l,i),lieu:j.lieu,...c}); }));
  return L.sort((a,b)=>(a.date+a.d).localeCompare(b.date+b.d)); }
const duree=c=>{ const m=t=>{ const [h,n]=String(t).split(':').map(Number); return h*60+n; }; return (m(c.f)-m(c.d))/60||0; };
const heures=n=>String(Math.round(n*100)/100).replace('.',',')+' h';
function mescours(){ const auj=iso(new Date()), T=mesSeances(), L=T.filter(c=>c.date>=auj); let mois='';
  let h=bandeauInstall()+`<h2>Mes cours</h2>`;
  if (!L.length) h+=`<div class="note">Aucun cours à venir à ton nom dans le planning publié.</div>`;
  else { h+=`<div class="card pres"><h3>Prochain cours</h3><p style="margin:2px 0 4px"><b>${esc(jourLong(L[0].date))}</b>, ${esc(hm(L[0].d))} – ${esc(hm(L[0].f))}</p><div>${esc(L[0].t)}${L[0].g?`<span class="badge">${esc(L[0].g)}</span>`:''}</div><div class="lieu">${esc(L[0].lieu||'')}</div></div>
    <p class="lieu" style="margin:0 0 10px">${L.length} séance${L.length>1?'s':''} à venir, ${heures(L.reduce((t,c)=>t+duree(c),0))} · ${heures(T.reduce((t,c)=>t+duree(c),0))} sur la saison, d’après le planning publié.</p><div class="card">`;
    for (const c of L){ const x=dt(c.date), m=MOIS[x.getMonth()]+' '+x.getFullYear(); if (m!==mois){ mois=m; h+=`<h3 class="mois">${esc(m)}</h3>`; }
      h+=`<div class="cr"><div class="pa" style="background:${COUL[c.k]||COUL.rouge}"></div><div class="hr">${esc(JOURS[x.getDay()].slice(0,3))} ${x.getDate()}<br><span class="pf">${esc(hm(c.d))}–${esc(hm(c.f))}</span></div><div><div class="tt">${esc(c.t)}${c.g?`<span class="badge">${esc(c.g)}</span>`:''}</div><div class="pf">${esc(c.lieu||'')}</div></div></div>`; }
    h+='</div>'; }
  $('#m').innerHTML=h+pied(); brancherInstall(); }

/* ---------- candidats retenus, reçus par courriel ---------- */
// le lien du courriel porte les fiches après le # : cette partie de l'adresse n'est jamais envoyée au serveur
const quand=c=>[c.date?jj(c.date).slice(0,5):'',c.h?hm(c.h):''].filter(Boolean).join(' à ');
function lireCode(t){ const d=x=>{ const m=/(?:#C=|ACTSC1:)([\w-]+)/.exec(x); if (!m) return null;
    try{ const o=JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(m[1].replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)))); return o.f==='acts-candidats'&&Array.isArray(o.c)&&o.c.length?o:null; }catch(e){ return null; } };
  t=String(t||''); return d(t)||d(t.replace(/\s+/g,'')); }
function recevoir(o){ let premier=null;
  for (const x of o.c.slice(0,100)){ const T=k=>String(x[k]||'').slice(0,3000); if (!x.id||!x.nom) continue;
    const d={prenom:T('prenom'),nom:T('nom'),niv:x.niv==='ESC2'?'ESC2':'ESC1',date:/^\d{4}-\d\d-\d\d$/.test(x.date)?x.date:'',h:T('h'),parcours:T('parcours'),videos:(Array.isArray(x.videos)?x.videos:[]).filter(u=>/^https:\/\//i.test(u)).slice(0,6),recu:1};
    let c=A.c.find(y=>y.ref===T('id'));
    if (c){ if (!c.signe) Object.assign(c,d); } else A.c.push(c={id:uid(),ref:T('id'),tech:tech(),n:[{},{},{},{}],avis:'',motif:'',signe:'',envoi:'',...d});
    premier=premier||c; }
  A.c.sort((a,b)=>((a.date||'9')+(a.h||'')).localeCompare((b.date||'9')+(b.h||''))); if (premier) A.sel=premier.id; garder(); }
function candidats(){ if (!ATTENTE){ vue='auditions'; aff(); return; } const ios=/iphone|ipad|ipod/i.test(navigator.userAgent)&&!navigator.standalone;
  $('#m').innerHTML=`<h2>Candidats retenus</h2><div class="card"><p style="margin:0 0 6px">La direction t’envoie ${ATTENTE.c.length} fiche${ATTENTE.c.length>1?'s':''}.</p>${ATTENTE.c.map(x=>`<div class="cr"><div><div class="tt">${esc(((x.prenom||'')+' '+(x.nom||'')).trim())}<span class="badge">${esc(x.niv||'')}</span></div><div class="pf">${esc(quand(x)||'Date à confirmer')}</div></div></div>`).join('')}
    <div class="rang"><button class="btn pri" id="recOk">Ajouter à mes auditions</button><button class="btn" id="recNon">Annuler</button></div></div>
    ${ios?'<div class="note">Si tu as déjà installé ACTS Profs sur ton iPhone, touche « Copier le code », ouvre l’appli, puis Auditions et « Coller un code ».<div class="rang"><button class="btn" id="recCopie">Copier le code</button></div></div>':''}`+pied();
  $('#recOk').onclick=()=>{ recevoir(ATTENTE); ATTENTE=null; vue='auditions'; aff(); }; $('#recNon').onclick=()=>{ ATTENTE=null; vue='auditions'; aff(); };
  if (ios) $('#recCopie').onclick=async e=>{ try{ await navigator.clipboard.writeText('ACTSC1:'+ATTENTE.code); e.target.textContent='Code copié'; }catch(x){ e.target.textContent='Copie le lien depuis le courriel'; } }; }
function coller(){ $('#m').innerHTML=`<h2>Coller un code</h2><div class="card"><p style="margin:0">Copie le lien ou le code reçu par courriel, puis colle-le ici.</p><label for="colT">Lien ou code</label><textarea id="colT" rows="4"></textarea><div class="alerte" id="colE" role="status"></div><div class="rang"><button class="btn pri" id="colOk">Voir les fiches</button><button class="btn" id="colNon">Annuler</button></div></div>`+pied();
  $('#colOk').onclick=()=>{ if (attendre($('#colT').value)) aff(); else $('#colE').textContent='Ce code est incomplet ou incorrect. Copie-le en entier depuis le courriel.'; }; $('#colNon').onclick=()=>{ vue='auditions'; aff(); }; }
function attendre(t){ const o=lireCode(t); if (!o) return false; o.code=/(?:#C=|ACTSC1:)([\w-]+)/.exec(t.replace(/\s+/g,''))[1]; ATTENTE=o; vue=moi()?'candidats':'entrer'; return true; }
function lireLien(){ if (!location.hash.startsWith('#C=')) return false; const ok=attendre(location.hash); try{ history.replaceState(null,'',location.pathname+location.search); }catch(e){} return ok; }
window.addEventListener('hashchange',()=>{ if (lireLien() && D) aff(); });
const fiche=c=>`<div class="card"><h3>${esc((c.prenom+' '+c.nom).trim())}<span class="badge">${esc(c.niv)}</span></h3><div class="lieu">Audition : ${esc(quand(c)||'date à confirmer')}</div>${c.parcours?`<p style="margin:10px 0 0;white-space:pre-line"><b>Parcours en danse</b>\n${esc(c.parcours)}</p>`:''}${c.videos.length?`<div class="rang">${c.videos.map((u,i)=>`<a class="btn" href="${esc(u)}" target="_blank" rel="noopener noreferrer">Vidéo${c.videos.length>1?' '+(i+1):''}</a>`).join('')}</div>`:''}`;

/* ---------- auditions ---------- */
const courant=()=>A.c.find(c=>c.id===A.sel)||A.c[0];
const statut=c=>c.envoi?'envoyée':c.signe?'signée':c.recu&&!c.n.some(n=>n.v)?(quand(c)||'à noter'):'en cours';
function manques(c){ const M=[]; if (!c.prenom||!c.nom) M.push('le prénom et le nom du candidat'); if (!c.tech) M.push('ta technique');
  criteres(c).forEach(([k],i)=>{ const n=c.n[i]||{}; if (!n.v) M.push(`la note « ${k} » (ou « non vu »)`); else if (/[DEF]/.test(n.v) && !(n.o||'').trim()) M.push(`l’explication du ${n.v} en « ${k} »`); });
  if (!c.avis) M.push('ton avis'); else if (c.avis!=='Favorable' && !(c.motif||'').trim()) M.push('la raison de ton avis'); return M; }
function nouveau(){ const c={id:uid(),prenom:'',nom:'',niv:'ESC1',date:iso(new Date()),tech:tech(),n:[{},{},{},{}],avis:'',motif:'',signe:'',envoi:''}; A.c.push(c); A.sel=c.id; garder(); auditions(); const e=$('#cPrenom'); if (e) e.focus(); }
function auditions(){ const c=courant(); if (c) A.sel=c.id;
  let h=`<div class="barre"><h2 style="flex:1;margin:0">Auditions</h2><button class="btn" id="colle">Coller un code</button><button class="btn pri" id="plus">Ajouter</button></div>`;
  if (!stockage) h+=`<div class="modif">Ce navigateur ne garde pas les fiches : envoie-les avant de fermer l’appli.</div>`;
  if (!c){ $('#m').innerHTML=h+`<div class="note"><b>Aucune fiche pour le moment.</b><br>Quand la direction t’envoie les candidats retenus, touche le lien du courriel : leurs fiches arrivent ici. Tu peux aussi ajouter un candidat toi-même. Tu passes de l’un à l’autre d’un toucher, et tout est gardé au fur et à mesure sur ce téléphone, même sans réseau.</div>`+pied(); $('#plus').onclick=nouveau; $('#colle').onclick=()=>{ vue='coller'; aff(); }; return; }
  h+=`<div class="cands" role="group" aria-label="Candidats">${A.c.map(x=>`<button data-c="${x.id}" class="${x===c?'on':''}" aria-pressed="${x===c}"><b>${esc((x.prenom+' '+x.nom).trim()||'Nouveau')}</b><small>${statut(x)}</small></button>`).join('')}</div>`;
  const fige=!!c.signe, dis=fige?' disabled':'';
  h+=c.recu?fiche(c):`<div class="card"><div class="duo"><div><label for="cPrenom">Prénom d’usage</label><input id="cPrenom" data-f="prenom" value="${esc(c.prenom)}"${dis}></div><div><label for="cNom">Nom</label><input id="cNom" data-f="nom" value="${esc(c.nom)}"${dis}></div>
    <div><label for="cNiv">Entrée visée</label><select id="cNiv" data-f="niv"${dis}>${['ESC1','ESC2'].map(n=>`<option${n===c.niv?' selected':''}>${n}</option>`).join('')}</select></div><div><label for="cDate">Date</label><input id="cDate" type="date" data-f="date" value="${esc(c.date)}"${dis}></div></div>`;
  h+=`<label for="cTech">Ta technique</label><select id="cTech" data-f="tech"${dis}><option value="">Choisir</option>${Object.keys(TECH).map(t=>`<option${t===c.tech?' selected':''}>${t}</option>`).join('')}</select></div>`;
  criteres(c).forEach(([k,d],i)=>{ const n=c.n[i]||(c.n[i]={}); h+=`<div class="card crit"><h3>${esc(k)}</h3><div class="lieu">${esc(d)}</div>
    <div class="notes" role="group" aria-label="Note ${esc(k)}">${LETTRES.map(([l,m])=>`<button data-n="${i}" data-v2="${l}" title="${m}" aria-pressed="${n.v===l}" class="${n.v===l?'on':''}"${dis}>${l}</button>`).join('')}<button data-n="${i}" data-v2="non vu" aria-pressed="${n.v==='non vu'}" class="nv ${n.v==='non vu'?'on':''}"${dis}>Non vu</button></div>
    <div class="sens" id="sens${i}">${sens(n.v)}</div><label for="o${i}">Observation : un fait, pas un jugement</label><textarea id="o${i}" rows="2" data-o="${i}"${dis}>${esc(n.o||'')}</textarea><div class="alerte" id="al${i}" role="status">${alerte(n.o)}</div></div>`; });
  h+=`<div class="card"><h3>Ton avis</h3><div class="notes avis" role="group" aria-label="Avis">${AVIS.map(a=>`<button data-a="${a}" aria-pressed="${c.avis===a}" class="${c.avis===a?'on':''}"${dis}>${a}</button>`).join('')}</div>
    <label for="cMotif">Ce qui manque, ou pourquoi (sauf avis favorable)</label><textarea id="cMotif" rows="2" data-f="motif"${dis}>${esc(c.motif)}</textarea><div class="alerte" id="alM" role="status">${alerte(c.motif)}</div></div><div id="fin"></div>
    <div class="rang"><button class="btn" id="suppr">Supprimer cette fiche</button></div>`;
  $('#m').innerHTML=h+pied(); fin();
  $('#plus').onclick=nouveau; $('#colle').onclick=()=>{ vue='coller'; aff(); };
  $$('[data-c]').forEach(b=>b.onclick=()=>{ A.sel=b.dataset.c; garder(); auditions(); window.scrollTo(0,0); });
  $$('[data-f]').forEach(e=>{ const f=()=>{ c[e.dataset.f]=e.value; if (e.dataset.f==='tech') ecrire('prof-tech',e.value); garder(); if (e.dataset.f==='motif') $('#alM').innerHTML=alerte(e.value); const b=$(`[data-c="${c.id}"] b`); if (b) b.textContent=(c.prenom+' '+c.nom).trim()||'Nouveau'; fin(); }; e.oninput=f; if (e.id==='cTech') e.onchange=()=>{ f(); auditions(); }; });
  $$('[data-n]').forEach(b=>b.onclick=()=>{ const i=+b.dataset.n; c.n[i].v=c.n[i].v===b.dataset.v2?'':b.dataset.v2; garder(); $$(`[data-n="${i}"]`).forEach(x=>{ const on=x.dataset.v2===c.n[i].v; x.classList.toggle('on',on); x.setAttribute('aria-pressed',on); }); $('#sens'+i).textContent=sens(c.n[i].v); fin(); });
  $$('[data-o]').forEach(e=>e.oninput=()=>{ c.n[+e.dataset.o].o=e.value; garder(); $('#al'+e.dataset.o).innerHTML=alerte(e.value); fin(); });
  $$('[data-a]').forEach(b=>b.onclick=()=>{ c.avis=c.avis===b.dataset.a?'':b.dataset.a; garder(); $$('[data-a]').forEach(x=>{ const on=x.dataset.a===c.avis; x.classList.toggle('on',on); x.setAttribute('aria-pressed',on); }); fin(); });
  let sur=0; $('#suppr').onclick=e=>{ if (!sur){ sur=1; e.target.textContent='Toucher encore pour supprimer'; e.target.classList.add('pri'); return; } A.c=A.c.filter(x=>x!==c); A.sel=null; garder(); auditions(); };
}
const sens=v=>{ const l=LETTRES.find(x=>x[0]===v); return l?`${l[1]} : ${l[2]}`:v==='non vu'?'Critère non vu : la direction regardera la vidéo.':''; };
const alerte=t=>{ const m=EVITER.exec(t||''); return m?`« ${esc(m[0])} » : décris plutôt ce que tu as vu dans le cours. Rien sur la santé, l’apparence, l’origine ou la religion.`:''; };
function fin(){ const c=courant(), z=$('#fin'); if (!c||!z) return; const M=manques(c);
  if (!c.signe) z.innerHTML=`<div class="card pres"><h3>Terminer la fiche</h3>${M.length?`<p style="margin:0">Il manque : ${M.map(esc).join(', ')}.</p>`:'<p style="margin:0">Tout est rempli. En signant, tu confirmes tes notes ; tu pourras rouvrir la fiche tant qu’elle n’est pas envoyée.</p>'}<div class="rang"><button class="btn pri" id="signer"${M.length?' disabled':''}>Signer : ${esc(nom())}</button></div></div>`;
  else z.innerHTML=`<div class="card pres"><h3>Envoyer à la direction</h3><p style="margin:0">Signée par ${esc(c.prof)} le ${esc(jj(c.signe.slice(0,10)))}. Le courriel part de ta messagerie vers ${esc((D.ecole||{}).courriel||'contact@acts-dance.com')}.</p>
    <div class="rang"><a class="btn pri" id="mail" href="${esc(lien(c))}">Préparer le courriel</a><button class="btn" id="copier">Copier le texte</button>${c.envoi?'':'<button class="btn" id="rouvrir">Rouvrir</button>'}</div>
    <div id="copie" role="status" class="lieu"></div>${c.envoi?`<p class="lieu" style="margin:10px 0 0">Notée comme envoyée le ${esc(jj(c.envoi.slice(0,10)))}. Elle s’effacera de ce téléphone 30 jours après.</p>`:'<label class="coche"><input type="checkbox" id="fait"> Le courriel est bien parti</label>'}
    <p class="lieu" style="margin:10px 0 0">Ne dis rien du résultat au candidat : « La direction te répondra. »</p></div>`;
  const on=(s,f)=>{ const e=$(s); if (e) e.onclick=f; };
  const maintenant=()=>{ const d=new Date(); return iso(d)+'T'+String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0'); };
  on('#signer',()=>{ if (manques(c).length) return; c.signe=maintenant(); c.date=c.date||iso(new Date()); c.prof=nom(); garder(); auditions(); $('#fin').scrollIntoView({block:'center'}); });
  on('#rouvrir',()=>{ c.signe=''; garder(); auditions(); });
  on('#copier',async()=>{ const t=texte(c); try{ await navigator.clipboard.writeText(t); $('#copie').textContent='Texte copié : colle-le dans un message à la direction.'; }catch(e){ $('#copie').innerHTML='<textarea rows="8" readonly id="txt"></textarea>'; $('#txt').value=t; $('#txt').select(); } });
  on('#fait',()=>{ c.envoi=maintenant(); garder(); auditions(); $('#fin').scrollIntoView({block:'center'}); });
}
// texte lisible, suivi d'une ligne que le logiciel ACTS Management pourra importer
function texte(c){ const N=criteres(c).map(([k],i)=>({k,v:c.n[i].v,o:(c.n[i].o||'').trim()}));
  const code=btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify({f:'acts-audition',v:1,ref:c.ref||'',prenom:c.prenom.trim(),nom:c.nom.trim(),niv:c.niv,date:c.date,tech:c.tech,prof:c.prof,n:N,avis:c.avis,motif:c.motif.trim(),signe:c.signe}))));
  return `Audition ACTS – ${c.prenom.trim()} ${c.nom.trim()}\n${c.tech} – entrée visée : ${c.niv} – ${jj(c.date)}\n\n${N.map(x=>`${x.k} : ${x.v}${x.o?`\n   ${x.o}`:''}`).join('\n')}\n\nAvis : ${c.avis}${c.motif.trim()?`\n   ${c.motif.trim()}`:''}\n\nSigné : ${c.prof}, le ${jj(c.signe.slice(0,10))} à ${c.signe.slice(11).replace(':','h')}\n\nACTS1:${code}`; }
const lien=c=>`mailto:${(D.ecole||{}).courriel||'contact@acts-dance.com'}?subject=${encodeURIComponent(`Audition – ${c.prenom.trim()} ${c.nom.trim()} – ${c.tech}`)}&body=${encodeURIComponent(texte(c))}`;

/* ---------- consignes ---------- */
function consignes(){ $('#m').innerHTML=`<h2>Consignes d’audition</h2>
  <div class="card pres"><b>Ton rôle : dire si le candidat peut suivre et progresser dans ton cours à ACTS.</b> La décision d’admission revient à la direction, après l’entretien.</div>
  <div class="card"><h3>Pendant le cours</h3><ol><li>Observe d’abord sans corriger, pour voir le niveau de départ.</li><li>Donne à chacun au moins deux corrections, puis regarde ce qu’il en fait.</li><li>Montre un enchaînement court : mémoire et musicalité.</li><li>Prévois les mêmes exercices, au même niveau, pour tous.</li></ol><p style="margin:0">Pas de photo ni de vidéo : les épreuves se déroulent à huis clos.</p></div>
  <div class="card"><h3>Ce qu’on regarde</h3><p><b>Graham</b> : engagement du centre et du dos, souffle, travail au sol, transfert du poids. Beaucoup découvrent la technique : note la capacité à comprendre et à reproduire, pas le vocabulaire.</p><p><b>Classique</b> : placement, en-dehors sans forcer, coordination des bras, équilibre, sauts et réceptions. On cherche une base solide pour un danseur contemporain, pas un profil de ballet.</p><p style="margin-bottom:0"><b>Contemporain</b> : appuis, entrées et sorties du sol, relâché, amplitude, rapport à l’espace. Valorise la disponibilité et la prise de risque maîtrisée.</p></div>
  <div class="card"><h3>Les notes</h3>${LETTRES.map(l=>`<div class="cr"><div class="let">${l[0]}</div><div><div class="tt">${l[1]}</div><div class="pf">${l[2]}</div></div></div>`).join('')}<p style="margin:8px 0 0">Note par rapport au niveau visé (ESC1 ou ESC2), pas aux autres candidats. Un D, un E ou un F doit toujours être expliqué.</p></div>
  <div class="card"><h3>Des faits, pas des jugements</h3><p><b>Écrire</b> : « Perd l’alignement du genou à la réception des sauts. » « S’arrête et quitte l’exercice après une correction. »</p><p style="margin-bottom:0"><b>Ne pas écrire</b> : « Pas un corps de danseuse. » « Instable. »</p></div>
  <div class="card"><h3>Ni demandé, ni écrit</h3><p style="margin:0">Santé physique ou psychique, blessures, traitement, grossesse, poids, apparence. Origine, communauté, religion, opinions, situation familiale ou financière. Si le candidat en parle de lui-même, écoute, n’écris rien et reviens au travail.</p></div>
  <div class="card auj"><h3>Douleur ou malaise</h3><p style="margin:0">Arrête l’exercice, préviens la direction et appelle le <a href="tel:15">15</a> en cas d’urgence. Dans la fiche, écris seulement « exercice non évalué ».</p></div>`+pied(); }

/* ---------- absences et retards des élèves ---------- */
// liste des élèves : prénom d'usage et promotion seulement (champ « eleves » de donnees.json, publié par ACTS Management)
function absenceprof(){ const E=D.ecole||{}, auj=iso(new Date());
  const passe=mesSeances().filter(c=>c.date<=auj).slice(-10).reverse();
  const EL=(TROMBI&&TROMBI.eleves&&TROMBI.eleves.length?TROMBI.eleves:(D.eleves||[])).filter(e=>e&&e.p), PROMOS=PROMOS_T(EL), photos=EL.some(e=>e.ph);
  const choixEleve=!EL.length ? `<input id="aEl" placeholder="Prénom de l’élève" autocomplete="off">`
    : photos ? `<input type="hidden" id="aEl" value=""><div class="choixel">${PROMOS.map(pr=>`<div class="mois">${esc(pr)}</div><div class="els">${EL.filter(e=>e.c===pr).map(e=>`<button type="button" data-el="${esc(e.p+' ('+e.c+')')}">${e.ph?`<img src="${e.ph}" alt="">`:'<span class="sansph"></span>'}<span>${esc(e.p)}</span></button>`).join('')}</div>`).join('')}</div>`
    : `<select id="aEl"><option value="">Choisir</option>${PROMOS.map(pr=>`<optgroup label="${esc(pr||'Autres')}">${EL.filter(e=>(e.c||'')===pr).sort((a,b)=>a.p.localeCompare(b.p,'fr')).map(e=>`<option value="${esc(e.p+(e.c?' ('+e.c+')':''))}">${esc(e.p)}</option>`).join('')}</optgroup>`).join('')}</select>`;
  $('#m').innerHTML=`<h2>Signaler une absence</h2><div class="card"><p style="margin:0">Pour signaler l’absence ou le retard d’un élève. Le courriel part de ta messagerie vers ${esc(E.courriel)}.</p>
   <label for="aEl">Élève</label>${choixEleve}
   <label for="aQuoi">Motif</label><select id="aQuoi"><option>Absent(e)</option><option>En retard</option><option>Parti(e) avant la fin</option></select>
   <label for="aCours">Cours</label><select id="aCours">${passe.map(c=>`<option>${esc(jourLong(c.date))}, ${esc(hm(c.d))}–${esc(hm(c.f))}, ${esc(c.t)}${c.g?' '+esc(c.g):''}</option>`).join('')}<option>Autre (à préciser)</option></select>
   <label for="aProp">Précision (facultatif)</label><textarea id="aProp" rows="3" placeholder="Par exemple : arrivé(e) à 9 h 40"></textarea>
   <p id="aErr" class="lieu" style="color:var(--rouge-txt);display:none;margin:8px 0 0">Choisis l’élève.</p>
   <div style="margin-top:16px"><button class="btn pri" id="aGo" style="width:100%;padding:13px">Préparer le courriel</button></div></div>`+pied();
  $('#aEl').oninput=$('#aEl').onchange=()=>{ $('#aErr').style.display='none'; };
  $$('[data-el]').forEach(b=>b.onclick=()=>{ $$('[data-el]').forEach(x=>x.classList.remove('on')); b.classList.add('on'); $('#aEl').value=b.dataset.el; $('#aErr').style.display='none'; });
  $('#aGo').onclick=()=>{ const el=$('#aEl').value.trim(); if (!el){ $('#aErr').style.display='block'; return; }
    const q=$('#aQuoi').value, c=$('#aCours').value, p=$('#aProp').value.trim();
    location.href=`mailto:${E.courriel}?subject=${encodeURIComponent(`${q} – ${el} – ${c}`)}&body=${encodeURIComponent(`Bonjour Frédéric,\n\nÉlève : ${el}\n${q}\nCours : ${c}${p?'\n\n'+p:''}\n\n${nom()}`)}`; }; }

/* ---------- branchement sur l'appli ---------- */
window.VUES_PROFS={mescours,auditions,consignes,absenceprof,trombi,entrer,candidats,coller};
window.piedProfs=()=>'';
const st=document.createElement('style'); st.textContent=`
.trombi{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:6px 0 14px}.trombi figure{margin:0;text-align:center}.trombi img,.trombi .sansph{width:100%;aspect-ratio:3/4;object-fit:cover;border-radius:10px;background:var(--line);display:block}.trombi figcaption{font:500 14px var(--titre);margin-top:4px}
.els{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:4px 0 10px}.els button{display:flex;flex-direction:column;align-items:center;gap:4px;border:2px solid var(--line);border-radius:12px;background:var(--champ);padding:6px 4px;color:var(--ink);font:14px Arial}.els img,.els .sansph{width:58px;height:58px;border-radius:50%;object-fit:cover;background:var(--line);display:block}.els button.on{border-color:var(--red);background:var(--red);color:#fff}
.choix{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}.ligne{display:flex;gap:8px}.ligne input{flex:1;min-width:0}
.duo{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 10px}.duo label{margin-top:4px}.duo>div:nth-child(n+3) label{margin-top:12px}
.mois{margin:14px 0 2px;color:var(--rouge-txt)}.mois:first-child{margin-top:0}.cr .hr .pf{font-weight:400}
.cands{display:flex;gap:8px;overflow-x:auto;margin:0 -12px 12px;padding:2px 12px}.cands button{flex:none;min-height:48px;max-width:190px;text-align:left;background:var(--carte);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:7px 12px;font:14px Arial}.cands b,.cands small{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.cands small{color:var(--muted);font-size:13px}.cands .on{background:#000;color:#fff;border-color:#000}.cands .on small{color:#d6d6d6}
.notes{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:6px;margin-top:10px}.notes button{min-height:48px;border:1px solid var(--line);border-radius:10px;background:var(--champ);color:var(--ink);font:500 20px var(--titre)}.notes .nv{grid-column:1/-1;min-height:44px;font:600 14px Arial}.notes button.on{background:var(--red);border-color:var(--red);color:#fff}.notes.avis{grid-template-columns:repeat(3,minmax(0,1fr))}.notes.avis button{font:600 14px Arial}
.sens{min-height:20px;font-size:14px;margin-top:8px}.alerte{font-size:14px;color:var(--rouge-txt)}.alerte:not(:empty){margin-top:6px}
.let{width:34px;flex:none;font:500 24px/1.1 var(--titre);color:var(--rouge-txt)}.card ol{margin:0 0 8px;padding-left:22px}.card li{margin-bottom:4px}
.btn{min-height:44px}.btn:disabled,.notes button:disabled:not(.on){opacity:.5}input:disabled,select:disabled,textarea:disabled{opacity:.75}
.coche{display:flex;align-items:center;gap:10px;color:var(--ink);font-size:15px;min-height:44px}.coche input{width:22px;height:22px;flex:none}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid var(--rouge-txt);outline-offset:2px}`;
document.head.append(st);
poserNav(); if (!lireLien()) vue=moi()?'mescours':'entrer'; charger();
}
