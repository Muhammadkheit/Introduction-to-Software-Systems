first=0
second=0
expected="Welcome to my cyber vault. You have 6 phases ..
try not to blow yourself up. Have a nice vacation!
Phase 1 solved. It was too easy. How about the next one?
That's number 2.  Keep going!
Halfway there! Already got a passing grade ;)
So you got that one.  Try this one.

BOOM!!!
A bomb was blown up. Be careful next time.."
for((first=0; first<1000; first++));
do
	for((second=0; second<1000; second++));
	do
		echo "testing $first $second"
		result=`echo "For NASA, space is still a high priority.
1 3 6 10 15 21
4 781
48 4
$first $second

		" | ./vault`
		#echo "$result"
		#echo "-----------------"
		#echo "$expected"
		if [[ "$result" != "$expected" ]]
		then
			echo "RES = $first $second"
			exit
		fi
	done
done

#
# -------------------------------------------------------------------------------------------------
# |  a  |  2  |  e  |  7  |  8  |  c  |  f  |  b  |  0  |  4  |  1  |  d  |  3  |  9  |  6  |  5  |
# -------------------------------------------------------------------------------------------------
#   0      1     2     3     4     5     6     7     8     9     a     b     c     d     e     f
#
# EAX = param_1
#
# ECX = 0
# EDX = 0
# RSI = &a[0]
#
# EDX += 1
# EAX = RSI + EAX * 4
# ECX += EAX
#
# if(0xf != EAX)
#      repeat...
#
#
#
#
