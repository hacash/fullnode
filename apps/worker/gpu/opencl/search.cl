#define ALIGN8 __attribute__((aligned(8)))
#define ALIGN __attribute__((aligned(16)))
#define ALIGN32 __attribute__((aligned(32)))
#define ALIGN64 __attribute__((aligned(64)))
#include "x16rs.cl"
#include "sha3_256.cl"
X16RS_DECLARE_H_BLAKE();

// The name alphabet has 17 entries. The running multiplier is always
// nonzero modulo 17, so a digit is zero iff either factor is divisible by 17.
inline uint zero_digit(hash_32 h, uint i) {
    return ((uint)h.h1[2*i] * h.h1[2*i+1]) % 17 == 0;
}

inline int qualifies(uint number, hash_32 seed, hash_32 h) {
    for (uint i=10; i<16; ++i) if (zero_digit(h,i)) return 0;
    uint limit = 255 - min(number / 65536U, 255U);
    for (uint i=0; i<32; ++i) {
        if (seed.h1[i] > limit ||
            (i < number / 42000U && seed.h1[i] >= 128 + 4*i)) return 0;
    }
    uint diff = number / 3277U;
    for (uint i=0; i<32; ++i) {
        if (diff < 255) return h.h1[i] <= 255 - diff;
        if (h.h1[i]) return 0;
        diff -= 255;
    }
    return 0;
}

inline int smaller(hash_32 a, hash_32 b) {
    for (uint i=0; i<32; ++i)
        if (a.h1[i]!=b.h1[i]) return a.h1[i]<b.h1[i];
    return 0;
}

// Each lane retains its best sample on device. The diagnostic mode alone
// writes every digest. Block work uses number=0 and a big-endian target.
__kernel void search(__constant uchar *input, ulong first, uint rounds,
                     uint count, uint number, uint mode, __global uint *lanes,
                     __global uint *result, uint capacity) {
    X16RS_INIT_SHARED_TABLES(get_local_id(0), get_local_size(0));
    size_t lane = get_global_id(0);
    if (lane >= count) return;
    uint winner=0, score=0;
    hash_32 best={0};
    for (ulong idx=lane; idx<count; idx+=get_global_size(0)) {
        ulong nonce = first + idx;
        hash_32 h, seed;
#ifdef FILTER_TEST
        if (mode==2) {
            for (uint i=0;i<32;++i) {
                seed.h1[i]=input[i];
                h.h1[i]=input[32+i];
            }
            h.h1[20]=input[64+(nonce%32)];
        } else
#endif
        {
            ulong ALIGN state[25] = {0};
            uchar *bytes = (uchar *)state;
            for (uint i=0; i<96; ++i) bytes[i] = input[i];
            bytes[135] = 0x80;
            for (uint i=0; i<(number ? 8 : 4); ++i)
                bytes[(number ? 39 : 82)-i] = (uchar)(nonce >> (8*i));
            rhash_sha3_permutation(state);

            for (uint i=0; i<4; ++i) h.h8[i] = seed.h8[i] = state[i];
            for (uint r=0; r<rounds; ++r) {
                #include "dispatch.cl"
            }
        }
        if (mode==1) {
            for (uint i=0;i<8;++i) lanes[8*idx+i]=h.h4[i];
            continue;
        }
        uint zeros=0;
        if (number) {
            while (zeros<16 && zero_digit(h,zeros)) ++zeros;
            if (zeros==10 && qualifies(number,seed,h)) {
                uint slot=atomic_inc(result);
                if (slot<capacity) result[10+slot]=(uint)idx;
            }
        }
        if (idx==lane || (number ? zeros>score : smaller(h,best))) {
            best=h; winner=(uint)idx; score=zeros;
        }
    }
    if (mode==1) return;
    __global uint *row=lanes+10*lane;
    row[0]=winner;
    row[1]=score;
    for (uint i=0;i<8;++i) row[2+i]=best.h4[i];
}

inline uint choose(__global const uint *lanes, uint a, uint b, uint number) {
    if (a==0xffffffffU) return b;
    if (b==0xffffffffU) return a;
    __global const uint *x=lanes+10UL*a, *y=lanes+10UL*b;
    if (number) {
        if (x[1]!=y[1]) return x[1]>y[1]?a:b;
    } else {
        __global const uchar *u=(__global const uchar *)(x+2), *v=(__global const uchar *)(y+2);
        for (uint i=0;i<32;++i) if (u[i]!=v[i]) return u[i]<v[i]?a:b;
    }
    return x[0]<y[0]?a:b;
}

// One work group, after search completes. Result words: hit count,
// best offset, eight digest words, then hit offsets.
__kernel void finish_batch(__constant uchar *input, __global const uint *lanes,
                           __global uint *result, uint active, uint number) {
    __local uint picks[64];
    uint id=get_local_id(0), pick=0xffffffffU;
    for (ulong i=id;i<active;i+=64) pick=choose(lanes,pick,(uint)i,number);
    picks[id]=pick;
    for (uint stride=32;stride;stride>>=1) {
        barrier(CLK_LOCAL_MEM_FENCE);
        if (id<stride) picks[id]=choose(lanes,picks[id],picks[id+stride],number);
    }
    if (id) return;
    __global const uint *row=lanes+10UL*picks[0];
    result[1]=row[0];
    for (uint i=0;i<8;++i) result[2+i]=row[2+i];
    if (number) return;
    __global const uchar *hash=(__global const uchar *)(row+2);
    for (uint i=0;i<32;++i) {
        if (hash[i]>input[96+i]) return;
        if (hash[i]<input[96+i]) break;
    }
    result[0]=1;
    result[10]=row[0];
}
