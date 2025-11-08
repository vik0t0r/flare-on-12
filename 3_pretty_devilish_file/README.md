# Pretty devilish file

1. We are given a pdf file (I have changed the extension so it does not get rendered): [pretty devilish file](pretty_devilish_file.txt).
2. If we run `qpdf --show-encryption pretty_devilish_file.txt` we see that it has a ciphered object with no password (and some warnings), we can get the deciphered object with `qpdf --decrypt pretty_devilish_file.txt decrypted.txt`: [decrypted.txt](decrypted.txt)
3. We see that there is a compressed stream, with `qpdf --stream-data=uncompress decrypted.txt uncompressed.txt`: [uncompressed.txt](uncompressed.txt)
4. We see the uncompressed stream, loading it on cyberchef we get a jpeg image: [image.jpeg](image.jpeg)

![cyberchef](cyberchef.png)

Then with [this tool](https://www.boxentriq.com/code-breaking/pixel-values-extractor) we can get the value of each pixel and retrieve the flag in decimal:

![pixel extractor](pixel_extractor.png)