LEAD_RESEARCHER_SIGNATURE = b'm\x1b@I\x1dAoe@\x07ZF[BL\rN\n\x0cS'
current_user = "username".encode()
res_val = ""
def hash(username):
    for i, c in enumerate(username):
        yield c ^ (i + 42)


for i,c in enumerate(LEAD_RESEARCHER_SIGNATURE):
    x = c ^ (i + 42)
    res_val = res_val+chr(x)
print(res_val)