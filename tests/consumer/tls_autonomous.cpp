// Never run: the linked audit must reject TLS-owned networking constructors.
extern "C" void* BIO_new_connect(const char*);
int main() { return BIO_new_connect("127.0.0.1:9") == nullptr; }
