# UnholyDragon

I found this challenge extremely easy to solve, quite disapointed for a number 4, turns out that I did just got lucky.

## How I solved it

We are given a corrupt exe, the first step is to fix the PE header of the executable:

![fix PE header 1](img/firstpatch.png)

Then I changed the filename to something else (I did this by mistake xd) and run it, it generates 150 files, for some reason the last one has also the corrupted header:

![run 150](img/run150.png)

After fixing the header too, this time without modifying the filename, we get the flag:

![flag](img/flag.png)








