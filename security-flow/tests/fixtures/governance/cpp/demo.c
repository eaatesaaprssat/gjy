void requireAdmin(void) {}
void exportPrivateKey(void) {}
void safe(void) { requireAdmin(); exportPrivateKey(); }
void unsafe(int admin) { if (admin) requireAdmin(); exportPrivateKey(); }
const char *readSecret(void) { return "secret"; }
void UploadFrom(const char *data) {}
void upload(void) { const char *secret = readSecret(); UploadFrom(secret); }
