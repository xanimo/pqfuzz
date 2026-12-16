// Plain driver in place of libFuzzer: runs LLVMFuzzerTestOneInput on each file named
// on the command line, in the order given, and prints "file <name>" before each so
// the verdict lines logged by verdicts.cpp can be attributed.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <vector>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
extern "C" void verdict_file(const char* name);
int main(int argc, char** argv)
{
    for (int i = 1; i < argc; i++) {
        FILE* f = fopen(argv[i], "rb");
        if (!f) { perror(argv[i]); return 2; }
        std::vector<uint8_t> buf;
        int c;
        while ((c = fgetc(f)) != EOF) buf.push_back((uint8_t)c);
        fclose(f);
        verdict_file(argv[i]);
        // libFuzzer never passes a null pointer; give an empty input a valid one
        static const uint8_t empty = 0;
        LLVMFuzzerTestOneInput(buf.empty() ? &empty : buf.data(), buf.size());
    }
    printf("replayed %d files\n", argc - 1);
    return 0;
}
