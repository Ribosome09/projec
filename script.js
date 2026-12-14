const rules = [
  {pattern: /(https?:\/\/|www\.)\S+|[\w-]+\.(com|kr|net|ly|gl|xyz|top)(\/\S*)?/gi, score: 30, reason: "링크가 포함되어 있습니다. 주소를 확인하세요."},
  {pattern: /(bit\.ly|han\.gl|vo\.la|tinyurl\.com)\/\S*/gi, score: 20, reason: "단축 주소는 실제 목적지를 숨길 수 있습니다."},
  {pattern: /긴급|즉시|지금 바로|오늘까지|정지|만료/g, score: 20, reason: "급하게 행동하도록 재촉하는 표현이 있습니다."},
  {pattern: /인증번호|비밀번호|주민등록|계좌|카드번호|본인\s?인증/g, score: 25, reason: "개인정보나 인증 정보를 요구하는 표현이 있습니다."},
  {pattern: /결제|환급|입금|송금|당첨|지원금/g, score: 15, reason: "금융·금전 관련 표현이 있습니다."},
  {pattern: /택배|경찰|검찰|은행|국세청|유출/g, score: 10, reason: "기관이나 서비스를 사칭할 때 쓰일 수 있는 표현이 있습니다."},
  {pattern: /\.apk|앱 설치|설치해/gi, score: 30, reason: "앱 설치를 유도하는 표현이 있습니다."}
];
const examples = [
  "[택배] 주소 오류로 배송이 정지되었습니다. 오늘까지 확인하세요 http://bit.ly/example",
  "긴급! 개인정보 유출 확인. 지금 바로 본인 인증 후 비밀번호를 변경하세요 www.safe-check.xyz",
  "[도서관] 빌리신 책의 반납일은 이번 주 금요일입니다."
];
const DEFAULT_SITES = [
  {name:"한국인터넷진흥원",domain:"kisa.or.kr"},
  {name:"국세청",domain:"nts.go.kr"},
  {name:"우체국",domain:"koreapost.go.kr"}
];
const STORAGE_KEY = "smishing_official_sites_v1";
const $ = id => document.getElementById(id);
let sites = loadSites();
function loadSites(){try{const saved=localStorage.getItem(STORAGE_KEY);return saved?JSON.parse(saved):[...DEFAULT_SITES];}catch{return [...DEFAULT_SITES];}}
function saveSites(){localStorage.setItem(STORAGE_KEY,JSON.stringify(sites));}
function normalizeDomain(value){let raw=value.trim().toLowerCase();if(!raw)return "";try{if(!/^https?:\/\//i.test(raw))raw="https://"+raw;const u=new URL(raw);return u.hostname.replace(/^www\./," ").trim().replace(/\.$/,"");}catch{return "";}}
function extractUrls(text){const found=text.match(/(?:https?:\/\/|www\.)[^\s<>"']+|\b(?:[a-z0-9-]+\.)+(?:com|kr|net|org|io|ly|gl|xyz|top)(?:\/[^\s<>"']*)?/gi)||[];return [...new Set(found.map(x=>x.replace(/[),.!?]+$/,"")))];}
function levenshtein(a,b){const row=Array.from({length:b.length+1},(_,i)=>i);for(let i=1;i<=a.length;i++){let prev=row[0];row[0]=i;for(let j=1;j<=b.length;j++){const temp=row[j];row[j]=Math.min(row[j]+1,row[j-1]+1,prev+(a[i-1]===b[j-1]?0:1));prev=temp;}}return row[b.length];}
function inspectUrl(value){let url;try{url=new URL(/^https?:\/\//i.test(value)?value:"https://"+value);}catch{return {state:"invalid",label:"주소 형식 확인 필요",detail:"URL을 정상적으로 해석할 수 없습니다."};}
 const host=url.hostname.toLowerCase().replace(/^www\./,"");
 if(url.protocol!=="https:")return {state:"warn",label:"주의: HTTPS가 아님",detail:"암호화 연결이 아닙니다. 이것만으로 악성 여부를 판단할 수는 없습니다."};
 const exact=sites.find(s=>host===s.domain||host.endsWith("."+s.domain));
 if(exact)return {state:"good",label:"등록 도메인과 일치",detail:`등록된 ${exact.name} (${exact.domain})의 도메인과 일치합니다. 페이지 안전성까지 보증하지는 않습니다.`};
 const similar=sites.find(s=>{const d=s.domain;const base=host.split(".").slice(-2).join(".");return levenshtein(base,d)<=1||base.replace(/[0-9]/g,"o")===d;});
 if(similar)return {state:"bad",label:"유사 도메인 의심",detail:`등록된 ${similar.name} 도메인과 비슷합니다. 공식 주소인지 별도로 확인하세요.`};
 return {state:"warn",label:"미등록 도메인",detail:"공식 사이트 목록에 없습니다. 미등록이라는 이유만으로 악성 사이트는 아닙니다."};
}
function addReason(text){const li=document.createElement("li");li.textContent=text;$("reasons").append(li);}
function renderHighlight(text,ranges){const target=$("marked");target.textContent="";ranges.sort((a,b)=>a[0]-b[0]);let last=0;for(const [start,end] of ranges){if(start<last)continue;target.append(document.createTextNode(text.slice(last,start)));const mark=document.createElement("mark");mark.textContent=text.slice(start,end);target.append(mark);last=end;}target.append(document.createTextNode(text.slice(last)));}
function check(){const text=$("message").value.trim();if(!text){$("level").textContent="문자를 먼저 입력하세요";$("score").textContent="--";return;}let score=0;const ranges=[];$("reasons").textContent="";$("urlResults").textContent="";
 for(const rule of rules){const matches=[...text.matchAll(rule.pattern)];if(!matches.length)continue;score+=rule.score;matches.forEach(m=>ranges.push([m.index,m.index+m[0].length]));addReason(`+${rule.score}점: ${rule.reason}`);}
 const urls=extractUrls(text);for(const value of urls){const result=inspectUrl(value);const card=document.createElement("div");card.className="url-card";const strong=document.createElement("strong");strong.textContent=value;const status=document.createElement("span");status.className=`status ${result.state}`;status.textContent=result.label;const detail=document.createElement("p");detail.textContent=result.detail;card.append(strong,status,detail);$("urlResults").append(card);if(result.state==="bad"){score+=25;addReason("+25점: 등록된 공식 도메인과 유사한 주소가 발견되었습니다.");}else if(result.state==="warn"){addReason("URL 참고: "+result.label+" — "+result.detail);}}
 if(!urls.length){const p=document.createElement("p");p.className="muted";p.textContent="문자에서 URL을 찾지 못했습니다.";$("urlResults").append(p);}score=Math.min(score,100);const label=score>=60?["위험","#c83d58"]:score>=30?["주의","#c17a16"]:["의심 표현 적음 (안전 보장 아님)","#25845c"];
 $("level").textContent=label[0];$("score").innerHTML=`${score}<small>점</small>`;$("bar").style.width=score+"%";$("bar").style.background=label[1];renderHighlight(text,ranges);if(!$("reasons").children.length)addReason("설정된 위험 패턴이 발견되지 않았습니다. 안전을 보장하지는 않습니다.");}
function renderSites(){const list=$("siteList");list.textContent="";if(!sites.length){const p=document.createElement("p");p.className="muted";p.textContent="등록된 사이트가 없습니다.";list.append(p);return;}sites.forEach((site,index)=>{const item=document.createElement("div");item.className="site-item";const info=document.createElement("div");const name=document.createElement("strong");name.textContent=site.name;const domain=document.createElement("span");domain.textContent=site.domain;info.append(name,domain);const del=document.createElement("button");del.className="delete";del.textContent="삭제";del.type="button";del.addEventListener("click",()=>{sites.splice(index,1);saveSites();renderSites();});item.append(info,del);list.append(item);});}
$("checkBtn").addEventListener("click",check);
document.querySelectorAll("[data-example]").forEach(btn=>btn.addEventListener("click",()=>{$("message").value=examples[Number(btn.dataset.example)];check();}));
document.querySelectorAll("[data-tab]").forEach(btn=>btn.addEventListener("click",()=>{document.querySelectorAll("[data-tab]").forEach(b=>b.classList.toggle("active",b===btn));$("analyzePanel").classList.toggle("hidden",btn.dataset.tab!=="analyze");$("sitesPanel").classList.toggle("hidden",btn.dataset.tab!=="sites");}));
$("siteForm").addEventListener("submit",e=>{e.preventDefault();const name=$("siteName").value.trim();const domain=normalizeDomain($("siteDomain").value);if(!domain||!domain.includes(".")){alert("올바른 도메인을 입력하세요. 예: example.go.kr");return;}if(sites.some(s=>s.domain===domain)){alert("이미 등록된 도메인입니다.");return;}sites.push({name,domain});saveSites();renderSites();e.target.reset();});
$("resetSites").addEventListener("click",()=>{if(confirm("기본 사이트 목록으로 복원할까요? 직접 추가한 목록은 사라집니다.")){sites=[...DEFAULT_SITES];saveSites();renderSites();}});
renderSites();
