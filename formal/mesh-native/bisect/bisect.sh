#!/usr/bin/env bash
# TEMPORARY: bisect ProVerif saturation blow-up. Removed before the final commit.
set -u
here="$(cd "$(dirname "$0")" && pwd)"; root="$here/.."
PV="${PROVERIF:-proverif}"; T="${BISECT_T:-120}"
out="$here/out"; rm -rf "$out"; mkdir -p "$out"
mk() { # name  (reads transformation from function tf_<name>)
  local n="$1"; local f="$out/$n.pv"
  local bf="$here/base.pv"; case "$n" in h_*) bf="$here/base2.pv";; esac
  cat "$root/lib/prims.pvl" "$root/lib/handshake.pvl" "$bf" > "$f"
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
tf_A() { sed -i '1i set preciseActions = yesWithoutArgsInNames.' "$1"; }
tf_B() { sed -i '1i set preciseActions = yes.' "$1"; }
tf_A_psign() { tf_psign "$1"; tf_A "$1"; }
tf_A_trans() { tf_trans "$1"; tf_A "$1"; }
tf_h_full() { :; }
tf_h_noC() { sed -i -E '/sC|certC|recC|spC|nodeC/d' "$1"; }
tf_h_noC_noBA() { tf_h_noC "$1"; sed -i -E '/!Initiator.*sB, certB, nodeB, nodeA/d; /!Responder.*sA, certA, nodeA, ph0/d; s/^  \| !Responder/    !Responder/' "$1"; }
tf_h_noC_norec() { tf_h_noC "$1"; sed -i -E 's/true, true, true, true, false\)/true, true, false, true, false)/; s/hn2, true, true, true, false, false, true\)/hn2, true, false, true, false, false, true)/' "$1"; }
tf_h_noC_noid() { tf_h_noC "$1"; sed -i -E 's/true, true, true, true, false\)/true, false, true, false, false)/; s/hn2, true, true, true, false, false, true\)/hn2, false, true, false, false, false, true)/' "$1"; }
tf_h_noC_resp1() { tf_h_noC "$1"; sed -i -E '/!Responder.*sA, certA, nodeA, ph0/d' "$1"; }
tf_h_leakC_noIC() { sed -i -E '/!Initiator.*nodeC/d' "$1"; }
tf_h_IC_noleak() { sed -i -E 's/out\(c, \(sC, certC, recC\)\);/out(c, (certC, recC));/' "$1"; }
tf_h_leakC_noIC_only_resB() { tf_h_leakC_noIC "$1"; sed -i -E '/!Responder.*sA, certA, nodeA, ph0/d; /!Initiator.*sB, certB, nodeB, nodeA/d' "$1"; }
names="${BISECT_NAMES:-h_leakC_noIC h_IC_noleak h_leakC_noIC_only_resB}"
for n in $names; do mk "$n"; done
run() {
  local n="$1" s e rc; ulimit -v 7500000
  s=$(date +%s)
  /usr/bin/time -f "%M KB maxrss" -o "$out/$n.time" timeout "$T" "$PV" "$out/$n.pv" > "$out/$n.log" 2>&1
  rc=$?; e=$(date +%s)
  echo "$n rc=$rc $((e-s))s $(cat "$out/$n.time" | tail -n1) | $(grep -E '^RESULT ' "$out/$n.log" | grep -v '^RESULT (' | head -n1 | cut -c1-150) | $(grep 'rules inserted' "$out/$n.log" | tail -n1)"
}
export -f run; export out PV T
printf '%s\n' $names | xargs -P 2 -I{} bash -c 'run {}' | tee "$out/summary.txt"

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
