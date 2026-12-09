#!/usr/bin/env bash
# TEMPORARY: bisect ProVerif saturation blow-up. Removed before the final commit.
set -u
here="$(cd "$(dirname "$0")" && pwd)"; root="$here/.."
PV="${PROVERIF:-proverif}"; T="${BISECT_T:-120}"
out="$here/out"; rm -rf "$out"; mkdir -p "$out"
mk() { # name  (reads transformation from function tf_<name>)
  local n="$1"; local f="$out/$n.pv"
  cat "$root/lib/prims.pvl" "$root/lib/handshake.pvl" "$here/base.pv" > "$f"
  "tf_$n" "$f"
}
tf_base() { :; }
tf_noflags() { sed -i -E 's/true, true, true, true, false\)/true, false, false, false, false)/; s/hn2, true, true, true, false, false\)/hn2, false, false, false, false, false)/' "$1"; }
tf_resp() { tf_noflags "$1"; sed -i -E '/^    !Initiator/d; s/^  \| !Responder/    !Responder/' "$1"; sed -i -E 's/event\(RConfirmed\(nodeA, nodeB, n, s, sr, k1, k2\)\) ==> false/event(RAccept(tg, nodeA, nodeB, n, su, s, ka, kb)) ==> false/; s/^query n: bitstring, s: bitstring, sr: bitstring, k1: bitstring, k2: bitstring;/query tg: bitstring, n: bitstring, su: bitstring, s: bitstring, ka: bitstring, kb: bitstring;/' "$1"; }
tf_init() { tf_noflags "$1"; sed -i -E '/^  \| !Responder/d' "$1"; sed -i -E 's/event\(RConfirmed\(nodeA, nodeB, n, s, sr, k1, k2\)\) ==> false/event(IBegin(nodeA, nodeB, n, s, k1, k2, sr)) ==> false/' "$1"; }
tf_noeq() { sed -i -E '/^equation forall a: scalar/d' "$1"; }
tf_noinwin() { sed -i -E '/let wok = inwin/d' "$1"; }
tf_selterm() { sed -i '1i set selFun = Term.' "$1"; }
tf_selmax() { sed -i '1i set selFun = TermMaxsize.' "$1"; }
tf_verb() { sed -i '1i set verboseRules = true.' "$1"; }
tf_psign() { sed -i -E 's/^fun sign\(sskey, bitstring\): bitstring\./fun sign(sskey, bitstring): bitstring [private]./' "$1"; }
tf_psign_noflags() { tf_psign "$1"; tf_noflags "$1"; }
tf_psign_resp() { tf_psign "$1"; tf_resp "$1"; }
tf_psign_noinwin() { tf_psign "$1"; tf_noinwin "$1"; }
tf_psign_noflags_noinwin() { tf_psign "$1"; tf_noflags "$1"; tf_noinwin "$1"; }
tf_verb_psign() { tf_psign "$1"; tf_verb "$1"; }
tf_verb_psign_resp() { tf_psign "$1"; tf_resp "$1"; tf_verb "$1"; }
tf_trans() { sed -i -E "s/true, false\)\$/true, true)/; s/false, false\)\$/false, true)/" "$1"; }
names="${BISECT_NAMES:-base}"
for n in $names; do mk "$n"; done
run() {
  local n="$1" s e rc
  s=$(date +%s)
  /usr/bin/time -f "%M KB maxrss" -o "$out/$n.time" timeout "$T" "$PV" "$out/$n.pv" > "$out/$n.log" 2>&1
  rc=$?; e=$(date +%s)
  echo "$n rc=$rc $((e-s))s $(cat "$out/$n.time" | tail -n1) | $(grep -E '^RESULT ' "$out/$n.log" | grep -v '^RESULT (' | head -n1 | cut -c1-150) | $(grep 'rules inserted' "$out/$n.log" | tail -n1)"
}
export -f run; export out PV T
printf '%s\n' $names | xargs -P 4 -I{} bash -c 'run {}' | tee "$out/summary.txt"

for n in $names; do
  case "$n" in verb*)
    echo "=== histogram of conclusions: $n"
    python3 - "$out/$n.log" <<'PY'
import sys,re,collections
txt=open(sys.argv[1],errors='replace').read()
blocks=txt.split('\n\n')
hist=collections.Counter(); hyp=collections.Counter(); samples=[]
for b in blocks:
    if not b.startswith('Rule with'): continue
    lines=b.split('\n')
    rule=' '.join(lines[1:-1])
    m=rule.rsplit('->',1)
    concl=(m[-1] if len(m)>1 else rule).strip()
    # strip name indices [...] to shorten
    c=re.sub(r'\[[^\[\]]*\]','[]',concl)
    c=re.sub(r'\[[^\[\]]*\]','[]',c)
    hist[c[:70]]+=1
    nh=rule.count('&&')+ (1 if len(m)>1 else 0)
    hyp[nh]+=1
    samples.append(rule)
print('rules',len(samples)); 
for k,v in hist.most_common(40): print(v,k)
print('hyp-count histogram',sorted(hyp.items())[:40])
import random
random.seed(1)
for r in random.sample(samples,min(6,len(samples))):
    r=re.sub(r'\[[^\[\]]*\]','[]',r); r=re.sub(r'\[[^\[\]]*\]','[]',r)
    print('SAMPLE',r[:900])
PY
  ;; esac
done
if [ -n "${BISECT_SRC:-}" ]; then
  d="$(mktemp -d)"; cd "$d"
  curl -fsSL https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz | tar xz
  cd proverif2.05
  echo "=== PRestr in pitsyntax"
  grep -n "PRestr\|PPRestr" src/pitsyntax.ml | head
  echo "=== newarg in parser"
  grep -n -B2 -A8 "^newarg" src/pitparser.mly | head -30
  echo "=== Restr translation"
  n=$(grep -n "| PRestr" src/pitsyntax.ml | sed -n 2p | cut -d: -f1)
  sed -n "$((n)),$((n+40))p" src/pitsyntax.ml
  echo "=== docs"
  ls docs; ls; grep -rn -i "name.*parameter\|nameDepend" src/param.ml | head
fi
