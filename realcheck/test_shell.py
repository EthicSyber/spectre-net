"""The command line of a simulated Linux computer next to the real bash, coreutils, grep, sed and awk.

Every script runs in an empty home folder on both sides, as somebody who is not root.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

import pytest

from spectrenet import PC, Network

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="needs Linux")

PROGRAMS = ["/usr/bin", "/bin"]
FILES = r'''
mkdir -p docs/old docs/new "two words"
printf 'apple 3 red\nbanana 12 yellow\ncherry 7 red\ndate 1 brown\nelder 7 black\n' > fruit
printf 'alice:x:1000:Alice A:/home/alice\nbob:x:1001:Bob B:/home/bob\ncarol:x:1002::/home/carol\n' > people
printf 'one\ntwo\ntwo\nthree\nthree\nthree\n' > dup
printf '10\n9\n100\n1\n' > nums
echo a > docs/a.txt; echo bb > docs/b.txt; echo ccc > docs/c.md; echo x > docs/old/x.txt; touch .hidden empty
'''
SHELL = r'''
echo "a  b" c  'd  e' f\ g
x=5; echo "$x ${x}y $((x * 2 + 1)) ${#x}"
echo ${none:-usual} ${none:=kept} $none ${x:+there}
p=/a/b/file.tar.gz; echo ${p##*/} ${p%/*} ${p%.gz} ${p%%.*} ${p#*/}
s="Hello World"; echo ${s:0:5} ${s:6} ${s: -3} ${s/o/0} ${s//o/0} ${s^^} ${s,,} ${#s}
echo {1..5} {a..e} {01..03} x{1,2,3}y {5..1..2}
echo docs/*.txt docs/* *.none
echo "$(echo inner) `echo old`"
for i in 1 2 3; do echo -n "$i "; done; echo
for f in docs/*.txt; do echo "$(basename $f .txt): $(cat $f)"; done
i=0; while [ $i -lt 4 ]; do i=$((i+1)); [ $i -eq 2 ] && continue; echo $i; done
i=0; until [ $i -ge 3 ]; do ((i++)); echo $i; done
for ((i=0; i<3; i++)); do echo c$i; done
if [ -f fruit ] && [ ! -d fruit ]; then echo file; elif false; then echo no; else echo other; fi
case abc in a*) echo starts;; *) echo no;; esac
case x in y|x) echo either;; esac
greet() { local who=$1; echo "hi $who $#"; return 3; }; greet ann bob; echo $?
false; echo $?; true; echo $?; ! true; echo $?
false && echo no || echo yes
(cd docs; pwd); pwd
{ echo one; echo two; } | wc -l
cat <<X
value $((1+1)) $HOME
X
cat <<'X'
value $HOME
X
cat <<< "here $((2*3))"
echo err >&2; echo out 2>/dev/null
ls nothing 2>/dev/null || echo "failed $?"
ls nothing > both 2>&1; cat both
echo one > f; echo two >> f; cat < f
read a b <<< "first second third"; echo "$b/$a"
while read name n colour; do echo "$colour-$name"; done < fruit
while IFS=: read user _ id rest; do echo "$id $user"; done < people
set -- a b "c d"; echo $# "$2" "$3"; for a in "$@"; do echo "<$a>"; done; shift; echo $1 "$*"
a=(one two three); echo ${a[1]} ${#a[@]} ${a[@]}; a+=(four); echo ${a[3]}
[[ hello == h* ]] && echo glob; [[ abc =~ ^a(.)c$ ]] && echo ${BASH_REMATCH[1]}
[[ -n "" || 3 -gt 2 ]] && echo yes
test 5 -gt 3 -a 2 -lt 1; echo $?
[ "a" = "b" ]; echo $?; [ -z "" ]; echo $?
echo $((7/2)) $((7%3)) $((2**10)) $((1<4)) $((5>3?10:20)) $((0x1f)) $(( (1+2)*3 ))
x=10; ((x+=5)); echo $x; let x=x*2; echo $x; echo $((x--)) $x
printf '%5d|%-5s|%05.2f|%x\n' 42 ab 3.14159 255; printf '%s\n' a b c
printf '%s is %d\n' ann 30 bob 41
nosuchthing; echo $?
cd nowhere; echo $?
cd docs/old && pwd && cd - > /dev/null && cd docs && pwd && cd .. && pwd
export V=seen; bash -c 'echo $V'; W=hid; bash -c 'echo "[$W]"'
V=just bash -c 'echo $V'; echo "[$V]"
echo 'echo "$0 $1 $#"; exit 4' > s.sh; bash s.sh one two; echo $?
echo 'echo ran' > s.sh; ./s.sh; echo $?; chmod +x s.sh; ./s.sh
type cd; type nosuch; echo $?
echo "a\tb"; echo -e "a\tb\x41"; echo -n no; echo
echo * | tr ' ' '\n' | head -3
echo "quote \" and \$x and \\"
unset x; echo "[$x]"; set -u; echo after; echo $x; echo never
set -e; echo one; false; echo two
trap 'echo bye' EXIT; echo work
seq 3 | while read n; do total=$((total + n)); done; echo "[$total]"
f() { echo $((${1} * 2)); }; y=$(f 21); echo $y
echo a; exit 3; echo b
x='a b   c'; echo $x; echo "$x"
echo ~ ~/docs
break; echo on
echo one;; echo two
if true; then echo unfinished
n=3; while ((n)); do echo $n; ((n--)); done
a=(x "y z"); for i in "${a[@]}"; do echo "<$i>"; done; echo "${!a[@]}" "${a[@]:1}"; a[5]=q; echo ${#a[*]} ${a[-1]}; unset a[0]; echo ${a[@]}
declare -A m=([one]=1 [two]=2); m[three]=3; echo ${m[two]} ${#m[@]}; for k in "${!m[@]}"; do echo $k=${m[$k]}; done | sort
f() { local x=in; echo $x; }; x=out; f; echo $x; g() { x=changed; }; g; echo $x
(x=sub; echo $x); echo "[$x]"
set -x; echo hi 'a b'; x=3
set -o pipefail; false | true; echo $?; echo ${PIPESTATUS[0]}
for i in 1 2 3; do for j in a b; do [ $i = 2 ] && break 2; echo $i$j; done; done
while getopts ab:c o -a -b val -x; do echo "$o $OPTARG"; done; echo $OPTIND
IFS=: read -r a b <<< 'x:y z:w'; echo "$a|$b"; IFS=- read -ra p <<< a-b-c; echo ${p[2]}
readonly r=1; r=2; echo never
x='*'; echo "$x" "a*"; [[ 'a*' == 'a*' ]] && echo same; [[ abc == 'a*' ]] || echo differs; [[ abc == a*c && ! x == y ]] && echo like
echo "${x:-$(echo "in")}" "${y:-"quoted"}" "$(echo "a b" | sed "s/a/$((1+1))/")"
mapfile -t rows < nums; echo ${rows[1]} ${#rows[@]}
printf '%s,' a b; printf '\n%-4s|%4s|%+d|%o|%e|%c|%%|%b\n' ab cd 5 8 1234.5 xyz 'a\tb'; printf '%q\n' 'a b'
echo $'a\tb\'c' "a'b" 'a"b' a\'b
if ((3 > 2)) && [[ -f fruit ]]; then echo both; fi; echo $((1 ? 2 : 3)) $((010)) $((-7 / 2)) $((-7 % 3)) $((~5)) $((6 & 3 | 8))
export A=1; env | grep ^A=; unset A; env | grep ^A=; echo $?
umask; umask 027; umask; umask -S
time=5; echo $time; echo "$#" "$0"; echo ${1:-none}
cat <<-X
	tabs $((1))
	X
echo $((5/0)); echo after
echo a > /dev/null > f2; ls f2; echo b | cat - fruit | head -2
[ 1 -eq a ]; echo $?; [ x; echo $?; [ -f ]; echo $?; test; echo $?
IFS=,; x="a,b,c"; for i in $x; do echo $i; done
x=aXbX; echo ${x/X/-} ${x//X} ${x/#a/b} ${x/%X/c} "${y:-a b}"
eval 'x=3; echo $x'
cat fruit | { read a; echo "first: $a"; }
echo $(< dup)
diff <(echo a) <(echo b)
mkdir q && cd q && touch a b && ls && cd .. && rm -r q && ls -d q
'''
FILE_TOOLS = r'''
ls
ls -A docs
ls docs empty
ls -1 docs
dd if=/dev/zero bs=10 count=2 2>/dev/null | wc -c
ls -d docs/*
ls -F
ls -R docs
ls -r docs
ls -S docs
ls nothing
ls -l docs | awk '{print $1, $2, $3 != "", $5, $NF}'
cat nothing; echo $?
cat fruit dup
cat -n fruit
cat -A people | head -1
cp fruit copy; cat copy; cp nothing x; cp docs there; echo $?
cp -r docs copied; ls copied; cp -r docs copied; ls copied
cp fruit dup docs; ls docs; cp fruit dup nothing
mv fruit moved; ls; mv moved docs; ls docs; mv nothing x
mv docs/a.txt docs/b.txt "two words"; ls "two words"
rm docs; rm nothing; rm -f nothing; echo $?; rm docs/a.txt; ls docs
rm -r docs; ls
rmdir docs; rmdir docs/new; ls docs; mkdir docs; mkdir a/b/c; mkdir -p a/b/c; ls -R a
touch new; ls -l new | cut -c1-10; chmod 600 new; stat -c '%a %A %s %n %F' new
chmod u+x,g-r,o=r new; stat -c %a new; chmod a+x new; stat -c %a new; chmod 999 new; chmod 755 nothing
umask 027; touch u; mkdir v; stat -c '%a %n' u v
ln -s fruit link; ls -l link | sed 's/.*link/link/'; cat link; readlink link; rm link; cat fruit | head -1
ln -s nowhere bad; cat bad; ls bad; test -e bad; echo $?; test -L bad; echo $?
ln -s docs dir; ls dir; ls -d dir/; cd dir; pwd; pwd -P; cd ..; pwd
find docs | sort
find docs -name '*.txt' | sort
find . -type d | sort
find docs -type f -name '*.md' -exec echo got {} \;
find docs -type f | sort | xargs wc -c
find . -maxdepth 1 -type f -empty -name "e*"
find docs -name x.txt -delete; find docs -name x.txt
find nothing
basename /a/b.txt .txt; dirname /a/b.txt; dirname x; basename /a/
realpath docs/../fruit
file fruit empty docs
du -s nothing
stat nothing
cmp fruit dup; cmp fruit fruit; echo $?
truncate -s 5 fruit; cat fruit; echo; wc -c fruit
touch -d '2024-02-03 04:05:06' t; stat -c '%y' t | cut -c1-19
touch a1 a2 b1; ls a?; ls [ab]1; rm a*; ls
cat docs
head -2 docs/a.txt nothing docs/b.txt
chmod 000 fruit; cat fruit; chmod 644 fruit; cat fruit | head -1
mkdir locked; chmod 000 locked; ls locked; touch locked/x; cd locked; chmod 755 locked
touch /etc/nope; rm /etc/passwd; echo x > /etc/nope; echo $?
'''
TEXT = r'''
grep red fruit; grep -c red fruit; grep -v red fruit; grep -n red fruit; grep -i ELDER fruit
grep -E '^(a|b)' fruit; grep -o '[0-9]\+' fruit; grep -w 7 fruit; grep nothere fruit; echo $?
grep -r bb docs; grep -l a docs/a.txt fruit; grep red nothing; echo $?
grep -A1 banana fruit; grep -B1 banana fruit; grep -C1 cherry fruit; grep -q red fruit; echo $?
grep -e apple -e date fruit; grep -F 'a.p' fruit; grep two dup fruit; grep -h two dup fruit
head -2 fruit; head -n -3 fruit; head -c 5 fruit; echo; tail -2 fruit; tail -n +4 fruit; tail -c 6 fruit
head -n 1 fruit dup; tail -n 1 fruit dup
wc fruit; wc -l fruit dup; wc -w < fruit; wc -c fruit; wc nothing
sort fruit; sort -r dup; sort -n nums; sort nums; sort -u dup; sort -k2 -n fruit; sort -t: -k3 -nr people
sort -k3,3 -k2,2n fruit
uniq dup; uniq -c dup; uniq -d dup; uniq -u dup; sort dup | uniq -c | sort -rn
cut -d: -f1 people; cut -d: -f1,3 people; cut -c1-3 fruit; cut -d' ' -f2- fruit; cut -f1 fruit | head -1
echo hello | tr a-z A-Z; echo hello | tr -d l; echo 'a   b' | tr -s ' '; echo abc | tr abc xy; echo a1b2 | tr -cd 0-9; echo
sed 's/red/blue/' fruit; sed -n 2p fruit; sed 2d fruit; sed -n '/banana/,/date/p' fruit; sed 's/a/A/g' fruit
sed -n '$p' fruit; sed '/red/d' fruit; sed 's/\([a-z]*\) \([0-9]*\)/\2 \1/' fruit; sed -E 's/([a-z]+) ([0-9]+)/\2-\1/' fruit
sed '1i\first' dup | head -2; sed '1a\after' dup | head -2; sed 's/two/2/2' dup; sed -n '/two/=' dup; sed 'y/abc/xyz/' fruit
sed -i 's/one/ONE/' dup; cat dup | head -1; sed -e 1d -e 's/t/T/' dup; sed '2q' fruit; sed 's/e$/E/;s/^/> /' dup
sed '2c\changed' dup | head -3; sed 's|/home|/Users|' people; sed 's/a/[&]/' fruit | head -2
awk '{print $1}' fruit; awk '$3 == "red"' fruit; awk '{s += $2} END {print s, NR, s/NR}' fruit; awk -F: '{print $1 "=" $3}' people
awk 'NR==2, NR==4 {print NR": "$0}' fruit; awk '/red/ {n++} END {print n}' fruit; awk '{print NF, $NF}' fruit
awk 'BEGIN {for (i=1;i<=3;i++) printf "%d-", i; print ""}'; awk '{a[$3]++} END {for (k in a) print k, a[k]}' fruit | sort
awk -v x=5 '$2 > x {print toupper($1), length($1), substr($1,1,2)}' fruit; awk 'BEGIN {OFS="-"} {$1=$1; print}' fruit
awk '{if ($2 > 5) print "big", $1; else print "small", $1}' fruit; awk 'BEGIN {print index("hello","l"), split("a b c",p), p[2]}'
awk '{gsub(/a/,"A"); print}' fruit; awk 'BEGIN {printf "%.2f %5s|%-5s|\n", 3.14159, "a", "b"}'; awk 'length($1) > 5' fruit
awk -F: '$3 >= 1001 {print $1; next} {print "no " $1}' people; awk 'END {print $0}' fruit; awk 'BEGIN{x["a"]=1; if ("a" in x) print "in"; delete x["a"]; print length(x)}'
echo a b c | xargs -n1 echo got; echo 'x y' | xargs echo; seq 3 | xargs -I{} echo n{}
seq 3; seq 2 4; seq 1 2 7; seq -s, 4; seq -w 8 10; seq 3 -1 1
tac dup; rev dup | head -2; nl fruit; paste -s -d, nums; paste nums dup; paste -d: nums nums
echo hi | tee t1 t2; cat t1 t2; echo more | tee -a t1 > /dev/null; cat t1
echo -n hello | md5sum; echo -n hello | sha256sum; echo hello | base64; echo aGVsbG8K | base64 -d
diff dup dup; echo $?; sed 's/two/2/' dup > d2; diff dup d2; echo $?; diff -u dup d2 | tail -n +3
expr 3 + 4; expr 3 \* 4; expr length hello; expr 5 \> 3
yes | head -2; yes no | head -1
echo 5 3 | awk '{print $1 % $2, $1 ^ $2, -$1, !$1}'
echo "b a" | awk '{t=$1; $1=$2; $2=t} 1'
comm <(sort nums) <(sort nums) | head -1
fold -w 3 <<< abcdefgh
sed -n '/two/{p;q}' dup; sed '/two/{s/t/T/;s/$/!/}' dup; sed 'N;s/\n/+/' dup; sed -n 'H;${x;s/\n/,/g;p}' dup; sed 'G' nums
sed ':a;N;$!ba;s/\n/ /g' dup; sed '/two/!d' dup; sed '2,4!d' fruit; sed '0~2d' fruit; sed '2,+1d' fruit; sed -n '2{=;p}' fruit
sed 's/\w\+/\U&/2' fruit; sed -E 's/^(.)/\u\1/' dup; sed 's/three/x/;ta;s/$/ -/;:a' dup; sed '/one/r nums' dup; sed '/two/w out' dup > /dev/null; cat out
sed 's/x' dup; sed 'k' dup; sed 's/a/b/z' dup; sed '/a' dup; sed '{p' dup; echo $?
sed "s#/home/\(.*\)#\1#" people; sed 's/[0-9]\{2,\}/N/' fruit; sed 's/[[:space:]].*//' fruit; sed '$!N;$!D' fruit; sed -n '$=' fruit
awk '{line[NR]=$0} END {for (i=NR;i>0;i--) print line[i]}' dup; awk 'NR%2' fruit; awk 'NF{$2="";print}' fruit; awk '!seen[$0]++' dup
awk -F'[ :]' '{print $1}' people fruit; awk 'FNR==1{print FILENAME}' fruit dup; awk '{print > $3".txt"}' fruit; cat red.txt; awk 'BEGIN{while(i<3){i++; if(i==2) continue; print i}}'
awk 'BEGIN{s="a,b,c"; n=split(s,x,","); for(i=1;i<=n;i++) printf "%s%s", x[i], (i<n ? "-" : "\n")}'; awk 'function d(x){return x*2} {print d($2)}' fruit
awk '$1 ~ /^b/ || $3 !~ /e/' fruit; awk 'BEGIN{print substr("hello",2,3), length("abc"), tolower("ABC"), int(3.9), 7%3, 2**3, 1/4, 1e6, 100000*100000}'
awk '{$3="x"}1' OFS=, fruit; awk 'BEGIN{print match("foobar","o+"), RSTART, RLENGTH; x="aXbX"; print gsub("X","-",x), x; print "a" "b" 1+2, 1==1.0, "10"<"9", 10<9}'
awk 'BEGIN{"echo hi" | getline x; print x; while ((getline l < "nums") > 0) n++; print n; exit 3}'; echo $?; awk 'BEGIN{print -3%2, 010, "3x"+1; printf("%c%5.1f|%-4d|%03d\n", 65, 2.25, 7, 7)}'
awk 'BEGIN { do { i++ } while (i < 5); print i; if (!(3 in a)) print "no"; print length() }' < nums; awk '/two/,/three/' dup; awk 'END{print NR}' nothing; echo $?
find . -name 'a.txt' -o -name 'c.md' | sort; find docs ! -name '*.txt' -type f | sort; find docs -size +2c -type f | sort; find docs -path '*old*' | sort; find . -iname '*.MD'
find docs -name '*.txt' -exec cat {} + | sort; find docs -mindepth 1 -maxdepth 1 -type d -printf '%f %y\n' | sort; find docs \( -name a.txt -o -name b.txt \) -print | sort; find docs -newer fruit | head -0
grep -rn b docs | sort; grep -rl a docs fruit | sort; grep -vc red fruit; grep -on '[aeiou]' nums fruit | head -3; grep -E '(an){2}' fruit; grep '[[:upper:]]' fruit people; grep -x two dup; grep '' empty; echo $?
grep -L red fruit dup; grep -m1 red fruit; grep 'a\|e' fruit | wc -l; grep -P '\d{2}' fruit; grep -- -x fruit; echo $?; grep '^$' fruit; echo $?; grep -Hn red fruit; grep -ic RED fruit;
ls -l | head -1 | cut -c1-5; ls *.zip; ls -d */; ls docs/*.txt docs/c.md; ls -p docs; ls -m docs; ls -1 -t docs > /dev/null; ls --color=never docs | wc -l
tr '\n' ' ' < dup; tr -s '\n' < dup | head -1; tr '[:lower:]' '[:upper:]' < nums; echo 'a-b_c' | tr -- '-_' '  '; echo hello | tr 'a-y' 'b-z'; echo aabb | tr -s ab x; echo ab12 | tr -d '[:digit:]'; echo x | tr
sort -t: -k2,2 people; sort -nru nums; printf '10.0.0.10\n10.0.0.9\n' | sort -V; printf '1K\n2M\n3\n' | sort -h; sort -c nums; echo $?; sort -k2nr fruit; sort -R dup | wc -l; sort nothing; echo $?; sort fruit nums | wc -l
cut -d: -f2-3 --output-delimiter=' ' people; cut -d: -f9 people; cut -d: -s -f1 fruit; cut fruit; cut -c2 nums; cut -d' ' -f1 --complement fruit; cut -c-2 fruit; cut -d, -f1 nothing; echo $?
echo 'one  two' | xargs; printf 'a\nb\n' | xargs -I% echo [%] %; echo 1 2 3 4 | xargs -n2; echo | xargs echo none; echo a | xargs -t echo; printf 'a b\0c' | xargs -0 -n1; echo x | xargs false; echo $?
uniq -i dup | wc -l; uniq -c < dup; printf 'a 1\nb 1\n' | uniq -f1; tail -n1 -q fruit dup; tail -n 2 dup nums; head -n1 < fruit; head -c-3 nums; head nothing; echo $?; tail -5 nothing; echo $?
split -l 2 fruit part; ls part*; cat partaa; expr 1 + a; echo $?; expr 1 - 1; echo $?; expr abc : 'a\(.\)'; expr 10 / 3 % 2; nl -ba fruit | head -1; cat -n < nums; cat -b dup | head -1; cat -s empty; cat -E nums
date -d '2024-02-29 1 year ago' +%F; date -d '2024-01-31 +2 days 05:06' '+%F %T %A %B %j %u %s'; date -d nonsense; echo $?; date -u -d 2024-02-03T04:05:06 +'%-d.%-m.%y %I %p %e|%k|%H:%M|%z %Z|%%'
md5sum nums dup > sums; md5sum -c sums; echo x >> nums; md5sum -c sums; echo $?; sha256sum nothing; echo $?; echo -n | sha1sum; echo 'a=1' | base64 -w0; echo; echo '!!' | base64 -d; echo $?
which ls; which nosuch; echo $?; command -v cd; command -v nosuch; echo $?; command echo yes; type ls | wc -l; true | false; echo $?; env X=1 bash -c 'echo $X'; env -i bash -c 'echo ${X:-none}'; nohup echo hi 2>/dev/null
echo a b | tee >(cat > /dev/null) | cat; diff fruit docs; diff -q fruit dup; diff nothing dup; echo $?; diff -r docs docs; echo $?; diff <(seq 5) <(seq 2 6)
date -d '2024-02-03' +%Y/%m/%d; date -u -d @0 +%F_%T
'''


def cases(text):
    """One per line, and those that go on below "<<X" belong together."""
    out, now, end = [], "", ""
    for row in text.strip("\n").split("\n"):
        now += ("\n" if now else "") + row
        found = re.search(r"<<-?'?([A-Z])'?$", row)
        end = found[1] if found else "" if row.strip("\t") == end else end
        if not end:
            out.append(now)
            now = ""
    return out


def plain(text, home="/home/user"):
    text = text.replace(home, "/home/user").replace("/usr/bin/", "").replace("/bin/bash: ", "bash: ")
    return re.sub(r"(?m)^bash: -c: ", "bash: ", text).replace("’", "'").replace("‘", "'").rstrip("\n")


@pytest.fixture(scope="module", autouse=True)
def awk_of_ubuntu():
    """A folder where `awk` is mawk, as on a fresh Ubuntu. Where gawk is installed too, `awk` means gawk."""
    folder = tempfile.mkdtemp()
    os.chmod(folder, 0o755)
    os.symlink("/usr/bin/mawk", os.path.join(folder, "awk"))
    PROGRAMS.insert(0, folder)
    yield
    PROGRAMS.remove(folder)
    shutil.rmtree(folder)


def real(script):
    home = tempfile.mkdtemp()
    try:
        if not os.geteuid():
            os.chown(home, 65534, 65534)
            os.chmod(home, 0o755)
        who = {"user": 65534, "group": 65534, "extra_groups": []} if not os.geteuid() else {}
        env = {"HOME": home, "PATH": ":".join(PROGRAMS), "LC_ALL": "C.UTF-8", "TZ": "UTC"}
        subprocess.run(["bash", "-c", FILES], cwd=home, env=env, check=True, **who)
        done = subprocess.run(["bash", "-c", "umask 022\n" + script], cwd=home, env=env, timeout=10, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, **who)
        return plain(done.stdout.decode("utf-8", "replace"), home)
    finally:
        subprocess.run(["chmod", "-R", "u+rwX", home], check=False)
        shutil.rmtree(home, ignore_errors=True)


def ours(script):
    net = Network()
    pc = net.add(PC("pc"))
    t = pc.terminal()
    t.run("umask 022")
    t.run(FILES)
    pc.write_file("/tmp/script", script)
    return plain(t.execute("bash -c \"umask 022\n$(cat /tmp/script)\" 2>&1 | cat"))


@pytest.mark.parametrize("script", cases(SHELL) + cases(FILE_TOOLS) + cases(TEXT))
def test_like_the_real_one(script):
    assert ours(script) == real(script)
