# Project Chimera

I solved this one with the python disassembly. Probably it would have been smarter to use https://pylingual.io/.

## Solution

I solved this manually just by staring at the disassembly. First I modified the provided file to dump the dissasembly using the dis module: [project_chimera.py](project_chimera.py)

A second stage is decompressed and launched:
![chimera1](img/firstStage.png)

Disassembling the second stage the username is compared against a constant and then is used as the ARC4 key to decipher the flag: [project_chimera2.py](project_chimera2.py)

![chimera2](img/secondStage.png)

With [reverse_username.py](reverse_username.py) I got the needed username, then with cyberchef the flag:

![flag](img/flag.png)