#!/bin/bash


#like workshop 
site="https://www.ynetnews.com/category/3082"
data=$(wget --no-check-certificate -O - $site 2>/dev/null)


#all the articles without repetitions,in alpbetical order
Articles=$(echo "$data" | grep -oP "https://(www.)?ynetnews.com/article/[0-9a-zA-Z]+" | sort | uniq )
Art_Num=$(echo "$Articles" | wc -l)
echo "$Art_Num"

#for loops to pass over all the articles
for article in ${Articles[@]};do


Currentlink=$(wget --no-check-certificate -O - $article 2>/dev/null)


#searching about the names and counting them
Net_Num=$(echo "$Currentlink" | grep -oP "(Netanyahu)" | wc -w)
Gan_Num=$(echo "$Currentlink" | grep -oP "(Gantz)" | wc -w)
Ben_Num=$(echo "$Currentlink" | grep -oP "(Bennett)" | wc -w)
Per_Num=$(echo "$Currentlink" | grep -oP "(Peretz)" | wc -w)


#if names are not mentioned as print -
if [ "$Net_Num" -eq "0" ] && [ "$Gan_Num" -eq "0" ] && [ "$Ben_Num" -eq "0" ] && [ "$Per_Num" -eq "0" ]; then

   echo "$article, -"

else

   echo "$article, Netanyahu, $Net_Num, Gantz, $Gan_Num, Bennett, $Ben_Num, Peretz, $Per_Num"

fi

done 


