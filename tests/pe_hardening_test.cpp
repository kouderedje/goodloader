
#include "image.h"
#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>
using namespace vp::pe;
static void put16(std::vector<uint8_t>& b, size_t p, uint16_t v){ memcpy(&b[p],&v,2); }
static void put32(std::vector<uint8_t>& b, size_t p, uint32_t v){ memcpy(&b[p],&v,4); }
static void put64(std::vector<uint8_t>& b, size_t p, uint64_t v){ memcpy(&b[p],&v,8); }
static std::vector<uint8_t> make(uint8_t* base, bool terminate) {
 std::vector<uint8_t> f(0x400);
 put16(f,0,0x5a4d); put32(f,0x3c,0x80); put32(f,0x80,0x4550);
 put16(f,0x84,0x8664); put16(f,0x86,1); put16(f,0x94,240);
 size_t o=0x98; put16(f,o,0x20b); put32(f,o+16,0); put64(f,o+24,(uint64_t)base);
 put32(f,o+56,0x1200); put32(f,o+60,0x200); put32(f,o+108,16);
 put32(f,o+112+9*8,0x1000); put32(f,o+112+9*8+4,40);
 size_t sh=o+240; memcpy(&f[sh],".rdata",6); put32(f,sh+8,0x1000); put32(f,sh+12,0x1000); put32(f,sh+16,0x200); put32(f,sh+20,0x200);
 // TLS directory: start/end zero, index and callbacks are VAs in mapped image.
 put64(f,0x200+16,(uint64_t)base+0x1180);
 put64(f,0x200+24,(uint64_t)base+(terminate?0x1100:0x11f8));
 put64(f,0x200+32,0);
 put64(f,0x300,(uint64_t)base+0x1100);
 if(terminate) put64(f,0x308,0);
 else put64(f,0x3f8,(uint64_t)base+0x1100);
 return f;
}
int main(){
 alignas(4096) static uint8_t room[0x3000];
 auto good=make(room,true); Image image{};
 assert(image_load(good.data(),good.size(),room,sizeof room,nullptr,&image)==Status::Ok);
 assert(image.tls_callback_count==1 && image.tls_callbacks);
 auto bad=make(room,false);
 assert(image_load(bad.data(),bad.size(),room,sizeof room,nullptr,&image)==Status::BadTls);
 // An optional header whose declared size cannot contain its directory count is rejected.
 auto malformed=good; put16(malformed,0x94,112);
 assert(image_load(malformed.data(),malformed.size(),room,sizeof room,nullptr,&image)==Status::NotPe);
}
