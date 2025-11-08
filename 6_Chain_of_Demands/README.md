# Chain of demands
The exe is a linux executable which turns out to be a pyinstaller packed program.

## Unpacking the executable
1. Unpack with [pyinstxtractor](https://github.com/extremecoders-re/pyinstxtractor).
2. Decompile with [pylingual](https://pylingual.io/) to get the original python code.

The challenge source code can be found in [challenge.py](challenge.py)

## Solving the 
This challenge was all about reversing a LCG. And then using the LCG values to create a RSA key and decrypt the message. However I do not remember to have done anything remarkable. I got stuck in the LCG retrieval process because there is a parameter generation decoy function. I am better off forgetting this one.