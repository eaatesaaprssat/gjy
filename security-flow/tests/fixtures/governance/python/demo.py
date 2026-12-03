def requireAdmin():
    pass
def exportPrivateKey():
    pass
def safe():
    requireAdmin()
    exportPrivateKey()
def unsafe(admin):
    if admin:
        requireAdmin()
    exportPrivateKey()
def readSecret():
    return "secret"
class S3:
    def put_object(self, Body):
        pass
def upload():
    secret = readSecret()
    S3().put_object(Body=secret)
