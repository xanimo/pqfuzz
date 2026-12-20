# SRC = a checkout of the tree whose src/crypto is under test.
# MLD = pq-code-package/mldsa-native.
SRC ?= $(CURDIR)
MLD ?= $(CURDIR)/ref/mldsa-native
CC   = clang
CXX  = clang++
SAN  = -fsanitize=address,undefined -fno-sanitize-recover=undefined
FLAGS ?= -g -O2 $(SAN)
B ?= build
SETS = 44 87

all: $(foreach s,$(SETS),$(B)/mldsa$(s)_diff $(B)/mldsa$(s)_verify $(B)/mkseeds$(s))

$(B)/ref%.o: $(MLD)/mldsa/mldsa_native.c
	@mkdir -p $(B)
	$(CC) $(FLAGS) -fsanitize=fuzzer-no-link -std=c99 -DMLD_CONFIG_PARAMETER_SET=$* -I$(MLD)/mldsa -c $< -o $@

$(B)/mldsa%.o: $(SRC)/src/crypto/mldsa%.cpp
	@mkdir -p $(B)
	$(CXX) $(FLAGS) -fsanitize=fuzzer-no-link -I$(SRC)/src -c $< -o $@

$(B)/shake.o: $(SRC)/src/crypto/shake.cpp
	@mkdir -p $(B)
	$(CXX) $(FLAGS) -fsanitize=fuzzer-no-link -I$(SRC)/src -c $< -o $@

$(B)/mldsa%_diff: mldsa_diff.cpp $(B)/ref%.o $(B)/mldsa%.o $(B)/shake.o
	$(CXX) $(FLAGS) -fsanitize=fuzzer -DSET=$* -I$(SRC)/src $^ -o $@

$(B)/mldsa%_verify: mldsa_verify.cpp $(B)/ref%.o $(B)/mldsa%.o $(B)/shake.o
	$(CXX) $(FLAGS) -fsanitize=fuzzer -DSET=$* -I$(SRC)/src $^ -o $@

$(B)/mkseeds%: mkseeds.cpp $(B)/mldsa%.o $(B)/shake.o
	$(CXX) $(FLAGS) -fsanitize=fuzzer-no-link -DSET=$* -I$(SRC)/src $^ -o $@

clean:
	rm -rf $(B)
.SECONDARY:

# Falcon-512 against PQClean, SLH-DSA-SHA2-128s against slhdsa-c.
PQC ?= $(CURDIR)/ref/pqclean
SLH ?= $(CURDIR)/ref/slhdsa-c
FZ = -fsanitize=fuzzer-no-link -DHAVE_CONFIG_H -I$(CURDIR)/cfg -I$(CURDIR)/cfg/config
FALCON_OWN = falcon512 falcon512_fft falcon512_fpr falcon512_ntru shake
FALCON_REF = codec common fft fpr keygen pqclean rng sign vrfy
SLH_OWN = slhdsa_sha2_128s sha256 hmac_sha256
SLH_REF = slh_dsa slh_sha2 sha2_256 sha2_512 slh_shake sha3_api sha3_f1600

more: $(B)/falcon_verify $(B)/slhdsa_verify $(B)/mkseeds_falcon $(B)/mkseeds_slhdsa

$(B)/own_%.o: $(SRC)/src/crypto/%.cpp
	@mkdir -p $(B)
	$(CXX) $(FLAGS) $(FZ) -I$(SRC)/src -c $< -o $@
$(B)/pqcf_%.o: $(PQC)/crypto_sign/falcon-512/clean/%.c
	@mkdir -p $(B)
	$(CC) $(FLAGS) $(FZ) -std=c99 -I$(PQC)/common -c $< -o $@
$(B)/pqc_fips202.o: $(PQC)/common/fips202.c
	$(CC) $(FLAGS) $(FZ) -std=c99 -I$(PQC)/common -c $< -o $@
$(B)/slhc_%.o: $(SLH)/%.c
	@mkdir -p $(B)
	$(CC) $(FLAGS) $(FZ) -std=c99 -I$(SLH) -c $< -o $@

$(B)/falcon_verify: falcon_verify.cpp $(FALCON_OWN:%=$(B)/own_%.o) $(FALCON_REF:%=$(B)/pqcf_%.o) $(B)/pqc_fips202.o
	$(CXX) $(FLAGS) -fsanitize=fuzzer -I$(SRC)/src $^ -o $@
$(B)/slhdsa_verify: slhdsa_verify.cpp $(SLH_OWN:%=$(B)/own_%.o) $(SLH_REF:%=$(B)/slhc_%.o)
	$(CXX) $(FLAGS) -fsanitize=fuzzer -I$(SRC)/src -I$(SLH) $^ -o $@
$(B)/mkseeds_falcon: mkseeds_fs.cpp $(FALCON_OWN:%=$(B)/own_%.o)
	$(CXX) $(FLAGS) $(FZ) -std=c++11 -DFALCON -I$(SRC)/src $^ -o $@
$(B)/mkseeds_slhdsa: mkseeds_fs.cpp $(SLH_OWN:%=$(B)/own_%.o)
	$(CXX) $(FLAGS) $(FZ) -std=c++11 -I$(SRC)/src $^ -o $@
$(B)/mkseeds_rootbyte: mkseeds_rootbyte.cpp $(SLH_OWN:%=$(B)/own_%.o)
	$(CXX) $(FLAGS) $(FZ) -std=c++11 -I$(SRC)/src $^ -o $@

# Wycheproof ML-DSA verify vectors through the in-house verifier.
.PHONY: vectors
vectors: $(B)/wyche44 $(B)/wyche87 $(B)/kat
$(B)/wyche%: wyche.cpp $(B)/mldsa%.o $(B)/shake.o
	$(CXX) $(FLAGS) -fsanitize=fuzzer-no-link -DSET=$* -I$(SRC)/src $^ -o $@

# Key generation and signing for Falcon-512 and SLH-DSA.
.PHONY: sign
sign: $(B)/falcon_diff $(B)/slhdsa_diff
$(B)/falcon_diff: falcon_diff.cpp $(FALCON_OWN:%=$(B)/own_%.o) $(FALCON_REF:%=$(B)/pqcf_%.o) $(B)/pqc_fips202.o
	$(CXX) $(FLAGS) -fsanitize=fuzzer -I$(SRC)/src $^ -o $@
$(B)/slhdsa_diff: slhdsa_diff.cpp $(SLH_OWN:%=$(B)/own_%.o) $(SLH_REF:%=$(B)/slhc_%.o)
	$(CXX) $(FLAGS) -fsanitize=fuzzer -I$(SRC)/src -I$(SLH) $^ -o $@

# Falcon round 3 known answers and SLH-DSA ACVP vectors through the in-house code.
$(B)/kat: kat.cpp $(B)/own_falcon512.o $(B)/own_falcon512_fft.o $(B)/own_falcon512_fpr.o $(B)/own_falcon512_ntru.o $(B)/own_shake.o $(B)/own_slhdsa_sha2_128s.o $(B)/own_sha256.o $(B)/own_hmac_sha256.o
	$(CXX) $(FLAGS) -fsanitize=fuzzer-no-link -I$(SRC)/src $^ -o $@

# Verification times against ECDSA. SECP is a built libsecp256k1 source directory.
SECP ?= $(SRC)/src/secp256k1
BENCH_SRC = falcon512 falcon512_fft falcon512_fpr falcon512_ntru shake mldsa44 mldsa87 slhdsa_sha2_128s shrincs sha256 hmac_sha256
$(B)/bench: bench.cpp
	g++ -O2 -std=c++11 -DHAVE_CONFIG_H -I$(CURDIR)/cfg -I$(CURDIR)/cfg/config -I$(SRC)/src -I$(SECP)/include $< $(BENCH_SRC:%=$(SRC)/src/crypto/%.cpp) $(SECP)/.libs/libsecp256k1.a -lgmp -o $@

# SHRINCS, whose reference is Python: a harness with no second verifier, and its replay.
SHR_OWN = shrincs sha256 hmac_sha256
shrincs: $(B)/shrincs_verify $(B)/shrincs_replay
$(B)/shrincs_verify: shrincs_verify.cpp $(SHR_OWN:%=$(B)/own_%.o)
	$(CXX) $(FLAGS) -fsanitize=fuzzer -I$(SRC)/src $^ -o $@
$(B)/shrincs_replay: shrincs_verify.cpp $(SHR_OWN:%=$(B)/own_%.o)
	$(CXX) $(FLAGS) $(FZ) -DREPLAY -I$(SRC)/src $^ -o $@
