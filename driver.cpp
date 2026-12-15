// Stands in for libFuzzer: runs every file under the directories given through the harness linked in.
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <string>
#include <vector>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
int main(int argc, char** argv)
{
    size_t n = 0;
    for (int a = 1; a < argc; a++) {
        DIR* d = opendir(argv[a]); if (!d) { perror(argv[a]); return 2; }
        while (struct dirent* e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            std::string p = std::string(argv[a]) + "/" + e->d_name;
            FILE* f = fopen(p.c_str(), "rb"); if (!f) continue;
            std::vector<uint8_t> b; uint8_t buf[4096]; size_t r;
            while ((r = fread(buf, 1, sizeof(buf), f)) > 0) b.insert(b.end(), buf, buf + r);
            fclose(f);
            LLVMFuzzerTestOneInput(b.data(), b.size()); n++;
        }
        closedir(d);
    }
    printf("%zu inputs, no disagreement\n", n);
    return 0;
}
