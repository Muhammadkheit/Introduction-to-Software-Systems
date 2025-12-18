
expected="Welcome to my cyber vault. You have 6 phases ..
try not to blow yourself up. Have a nice vacation!
Phase 1 solved. It was too easy. How about the next one?
That's number 2.  Keep going!
Halfway there! Already got a passing grade ;)
So you got that one.  Try this one.
Good work!  On to the final...

BOOM!!!
A bomb was blown up. Be careful next time.."
for((p0=0; p0<7; p0++));
do
for((p1=0; p1<7; p1++));
do
for((p2=0; p2<7; p2++));
do
for((p3=0; p3<7; p3++));
do
for((p4=0; p4<7; p4++));
do
for((p5=0; p5<7; p5++));
do
	echo "testing $p0 $p1 $p2 $p3 $p4 $p5"
	result=`echo "When a problem comes along, you must zip it!
1 3 6 10 15 21
0 w 960
66 2
5 115
$p0 $p1 $p2 $p3 $p4 $p5
	" | ./vault`

	#echo "$result"
	#echo "-----------------"
	#echo "$expected"
	if [[ "$result" != "$expected" ]]
	then
		echo "RES = $p0 $p1 $p2 $p3 $p4 $p5"
		exit
	fi


done
done
done
done
done
done





#
#
#
# node1 -> node2 -> node3 -> node4 -> node5 -> node6 -> 0
# 0x225    0x311    0x377    0x16f    0x85     0x317
#
#
#
#
#
#
#
#
#
