Hohha Dynamic XOR is a new symmetric encryption algorithm developed for Hohha Secure Instant Messaging Platform and opened to the public via dual licence MIT and GPL.

The essential logic of the algorithm is using the key as a "jump table" which is dynamically updated with every "jump" and to resist as much as possible to cryptro-analysis with "hidden" values.
Our aim is to create maximum random output from "any" input. It may an all 0 file or all random distribution. It doesn't matter. In order to do this, we have : 

* Salt: 8 bytes of random salt data
* KeyCheckSum(or KC): 4 bytes of key body crc
* Body: KeyBody bytes of key body
* M: Our moving pointer on the key body, which tells us where we are
* InOutBuf: Plaintext(or ciphertext for decryption)
* We must use those variables in order to:
*   Create maximum random output to prevent detecting a pattern on ciphertext
*   Hide the key body even if the attacker knows both the ciphertext and the plaintext

Method:

*   Our first number to be XORed with the first plaintext byte completely depends on the random salt value
*   Our starting point on the key body completely depends on the random salt value
*   All subsequent ciphertext outputs depend on the starting values: Even attacker intercepts the ciphertext and plaintext, the data gathered will not be useful for subsequent encryptions. Because, they will use different salt data.
*   To hide our key body elements
*     We XOR at least two body elements(jumps) with each other.
*     We use a third dynamic variable initially set to Key CRC and dynamically updated according to plaintext checksum
*     Our jump start point and steps are hidden
*     We update our key body according the salt values
*     So, for every byte encrypted, one key body element(at an unknown position to attacker) is set to a different value
*     We use the previous XOR value obtained to XOR with the next XOR value(chaining)
  
Briefly, we start from a random position, we make random steps, we xor hidden body values and every time we encrypt a byte, we also change this unknown body values. And the result of the next encrypted ciphertext depends on the previous one. This is fundamentally the basic logic. 
</pre>
Here is the encryption code:
```C
uint32_t xorEncrypt(uint8_t *K, uint8_t *Salt, uint32_t KeyCheckSum, size_t InOutDataLen, uint8_t *InOutBuf)
{ // Encrypts message and returns CRC32 of the PLAINTEXT!
  // SaltData is a SALT_SIZE bytes uint8 array! 
  // Our aim is to create maximum random output from "any" input. It may an all 0 file or all random distribution. It doesn't matter
  // In order to do this, we have : 
  //   Salt: 8 bytes of random salt data
  //   KeyChecksum: 32 bit CRC key checksum
  //   Body: KeyBody bytes of key body
  //   Checksum: Plaintext crc checksum
  //   M: Our moving pointer on the key body, which tells us where we are
  //   InOutBuf: Plaintext(or ciphertext for decryption)
  // We must use those variables in order to:
  //   Create maximum random output to prevent detecting a pattern on ciphertext
  //   Hide the key body even if the attacker knows both the ciphertext and the plaintext
  // Method:
  //   Our first number to be XORed with the first plaintext byte completely depends on the random salt value
  //   Our starting point on the key body depends on the random salt value
  //   All subsequent ciphertext outputs completely depend on the starting values: Even attacker intercepts the ciphertext and plaintext,
  //       the data gathered will not be useful to deciphher subsequent encryptions. Because, they will use different salt data.
  //   To hide our key body elements
  //     We XOR at least two body elements(jumps) with each other.
  //     We use a third dynamic variable initially set to Key CRC and dynamically updated according to plaintext checksum
  //     We update key body elements according to Salt values
  //     We update salt data according to key body elements
  //     Our jump start point and steps are hidden
  //     We use the previous XOR values obtained to XOR with the next XOR values(chaining)
  register uint32_t Salt1,Salt2;
  register size_t t = InOutDataLen;
  register uint8_t tt;
  register uint32_t M; // This is our moving pointer on key body bytes
  register uint32_t Checksum=0xffffffff, V = KeyCheckSum;
  register uint32_t BodyMask = GetBodyLen(K)-1; // +1 because we will use this "Mersenne number" for & operation instead of modulus operation
  register uint8_t *p;
  uint8_t Body[MAX_BODY_SIZE];
  
  memcpy(Body,K+SP_BODY, BodyMask+1);
  p = InOutBuf;
  // We compute our start values as much randomly as possible upon salt(or nonce or iv) value which is transmitted with every data to be encrypted or decrypted
  Salt1 = ((uint32_t)(Salt[0]) & ((uint32_t)(Salt[1]) << 8) & ((uint32_t)(Salt[2]) << 16) & ((uint32_t)(Salt[3]) << 24));
  Salt2 = ((uint32_t)(Salt[4]) & ((uint32_t)(Salt[5]) << 8) & ((uint32_t)(Salt[6]) << 16) & ((uint32_t)(Salt[7]) << 24));
  // Our initial jump position in the key body depends on a random value
  M = ((((uint32_t)Salt[3]) * ((uint32_t)Salt[7]))) & BodyMask;
  
  while (t--)
  { 
    // First jump point
    Salt1 ^= (uint32_t)(Body[M]);
    Body[M] = (uint8_t)(Salt2); 
    M = (M^Salt2) & BodyMask; 
    ROL32_1(Salt2);
    
    // Second jump point
    Salt2 ^= (uint32_t)(Body[M]);
    Body[M] = (uint8_t)(Salt1); 
    M = (M^V) & BodyMask; 
    ROR32_1(Salt1);
    
    // Following jumps
    for (tt=2; tt<GetNumJumps(K); tt++)
    {
      if (tt&1)
      {
        Salt2 ^= (uint32_t)(Body[M]);
        Body[M] = (uint8_t)(Salt1); 
        M = (M^Salt1) & BodyMask; 
        ROR32_1(Salt1);
      }
      else {
        Salt1 ^= (uint32_t)(Body[M]);
        Body[M] = (uint8_t)(Salt2); 
        M = (M^Salt2) & BodyMask; 
        ROL32_1(Salt2);
      }
    }
    Checksum = CRC32Table[*p ^ ((Checksum >> 24) & 0xff)] ^ (Checksum << 8); 
    *p ^= ((uint8_t)(Salt1^Salt2^V));
    V ^= Checksum;
    ROL32_1(V);
    p++;
  }
  return Checksum ^ 0xffffffff;
} 
```

Briefly, to decypher a ciphertext, a cracker needs to find out the key, and, to find out the key, cracker needs to find out the plaintext and the random value which, isi different for every encryption. The key is also dynamically updated according to plaintext and the random value and the jump path is chosen accoding to plaintext+encrypted text during encryption process; Probably not impossible, in theory, but in practice very difficult!

I believe this algorithm is the future of encryption. It may not be perfect. However, I believe, this "dynamic key" model is the right way for encryption security. This project is in the public domain, thus public property, and I believe we all can benefit greatly from it. By Open Sourcing this code, I hope to make it faster and stronger together.

The algorithm is quite young, but, as demonstrated by the visual proofs at my blog http://ismail-kizir.blogspot.com.tr/2015/11/visual-proofs-of-hohha-dynamic-xor.html
, it seems to have a good random distribution and to be promising. 
The algorithm is considered to be stable unless proven otherwise by the tests we will apply.


Please feel free to test it and share your success or faux-pas: ikizir@gmail.com
