/* 独立校验 OAF feature.bin：从 open-app-filter/src/fwx_feature.c 抽取的算法 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEADER_SIZE 24U
static const unsigned char magic[4] = {'F','W','X','B'};
static const uint32_t key[4] = {0x8f4c29a1U,0x73b6d502U,0xc14e87f3U,0x2ad95b60U};

static uint16_t le16(const unsigned char *p){return (uint16_t)(p[0]|(p[1]<<8));}
static uint32_t le32(const unsigned char *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static uint64_t le64(const unsigned char *p){return (uint64_t)le32(p)|((uint64_t)le32(p+4)<<32);}
static void put32(unsigned char *p,uint32_t v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}
static uint32_t crc32_c(const unsigned char *d,size_t n){uint32_t c=0xffffffffU;size_t i;int b;for(i=0;i<n;i++){c^=d[i];for(b=0;b<8;b++)c=(c>>1)^(0xedb88320U&(0U-(c&1U)));}return ~c;}
static void xtea(uint32_t v[2]){uint32_t v0=v[0],v1=v[1],sum=0,delta=0x9e3779b9U;int r;for(r=0;r<32;r++){v0+=(((v1<<4)^(v1>>5))+v1)^(sum+key[sum&3U]);sum+=delta;v1+=(((v0<<4)^(v0>>5))+v0)^(sum+key[(sum>>11)&3U]);}v[0]=v0;v[1]=v1;}

int main(int argc,char **argv){
    if(argc<2){fprintf(stderr,"usage: %s feature.bin\n",argv[0]);return 2;}
    FILE *fp=fopen(argv[1],"rb"); if(!fp){perror("open");return 2;}
    fseek(fp,0,SEEK_END); long len=ftell(fp); fseek(fp,0,SEEK_SET);
    if(len<24){fprintf(stderr,"too short\n");return 2;}
    unsigned char *buf=malloc((size_t)len); if(!buf)return 2;
    if(fread(buf,1,(size_t)len,fp)!=(size_t)len){fprintf(stderr,"read fail\n");return 2;}
    fclose(fp);
    if(memcmp(buf,magic,4)||buf[4]!=1||buf[5]!=1||le16(buf+6)!=HEADER_SIZE){fprintf(stderr,"bad header\n");return 1;}
    uint32_t plain_len=le32(buf+8), want_crc=le32(buf+12); uint64_t nonce=le64(buf+16);
    if((size_t)len!=HEADER_SIZE+plain_len){fprintf(stderr,"length mismatch\n");return 1;}
    unsigned char *plain=malloc(plain_len+1); memcpy(plain,buf+HEADER_SIZE,plain_len);
    uint64_t ctr=nonce; size_t off=0;
    while(off<plain_len){uint32_t blk[2]={(uint32_t)ctr,(uint32_t)(ctr>>32)};xtea(blk);unsigned char s[8];put32(s,blk[0]);put32(s+4,blk[1]);for(size_t i=0;i<8&&off<plain_len;i++,off++)plain[off]^=s[i];ctr++;}
    plain[plain_len]=0;
    uint32_t got=crc32_c(plain,plain_len);
    printf("magic=OK version=%u algo=%u header=%u\n",buf[4],buf[5],le16(buf+6));
    printf("plain=%u bytes crc=%08x expected=%08x %s\n",plain_len,got,want_crc,got==want_crc?"OK":"FAIL");
    printf("nonce=%016llx\n",(unsigned long long)nonce);
    if(got!=want_crc)return 1;
    int lines=0; char *p=(char*)plain; char *nl;
    while((nl=strchr(p,'\n'))!=NULL && lines<8){*nl=0;printf("  %s\n",p);p=nl+1;lines++;}
    free(plain);free(buf);return 0;
}
