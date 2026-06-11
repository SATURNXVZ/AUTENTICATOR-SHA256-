#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define BUFFER_SIZE 4096

// ==================== IMPLEMENTAÇÃO SHA256 ====================

typedef struct {
    uint32_t estado[8];
    uint8_t buffer[64];
    uint64_t contador;  // contador em BITS
} SHA256_CTX;

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t rotr(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22))
#define EP1(x) (rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25))
#define SIG0(x) (rotr(x, 7) ^ rotr(x, 18) ^ ((x) >> 3))
#define SIG1(x) (rotr(x, 17) ^ rotr(x, 19) ^ ((x) >> 10))

static void sha256_transform(SHA256_CTX *ctx) {
    uint32_t W[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t T1, T2;
    int i;
    
    for (i = 0; i < 16; i++) {
        W[i] = (ctx->buffer[i*4] << 24) | (ctx->buffer[i*4+1] << 16) | 
               (ctx->buffer[i*4+2] << 8) | (ctx->buffer[i*4+3]);
    }
    
    for (i = 16; i < 64; i++) {
        W[i] = SIG1(W[i-2]) + W[i-7] + SIG0(W[i-15]) + W[i-16];
    }
    
    a = ctx->estado[0];
    b = ctx->estado[1];
    c = ctx->estado[2];
    d = ctx->estado[3];
    e = ctx->estado[4];
    f = ctx->estado[5];
    g = ctx->estado[6];
    h = ctx->estado[7];
    
    for (i = 0; i < 64; i++) {
        T1 = h + EP1(e) + CH(e, f, g) + K[i] + W[i];
        T2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }
    
    ctx->estado[0] += a;
    ctx->estado[1] += b;
    ctx->estado[2] += c;
    ctx->estado[3] += d;
    ctx->estado[4] += e;
    ctx->estado[5] += f;
    ctx->estado[6] += g;
    ctx->estado[7] += h;
}

static void sha256_init(SHA256_CTX *ctx) {
    ctx->estado[0] = 0x6a09e667;
    ctx->estado[1] = 0xbb67ae85;
    ctx->estado[2] = 0x3c6ef372;
    ctx->estado[3] = 0xa54ff53a;
    ctx->estado[4] = 0x510e527f;
    ctx->estado[5] = 0x9b05688c;
    ctx->estado[6] = 0x1f83d9ab;
    ctx->estado[7] = 0x5be0cd19;
    ctx->contador = 0;
    memset(ctx->buffer, 0, 64);
}

static void sha256_update(SHA256_CTX *ctx, const uint8_t *dados, size_t tamanho) {
    size_t i;
    size_t espaco;
    
    for (i = 0; i < tamanho; i++) {
        espaco = (size_t)((ctx->contador / 8) % 64);
        ctx->buffer[espaco] = dados[i];
        ctx->contador += 8;
        
        if (espaco == 63) {
            sha256_transform(ctx);
        }
    }
}

static void sha256_final(SHA256_CTX *ctx, uint8_t *saida) {
    uint64_t contador_bits = ctx->contador;
    size_t espaco = (size_t)((ctx->contador / 8) % 64);
    uint8_t padding[64];
    size_t pad_len;
    int i;
    
    // Adiciona o byte 0x80
    padding[0] = 0x80;
    pad_len = 1;
    
    // Calcula quanto padding é necessário
    if (espaco < 56) {
        pad_len = 56 - espaco;
    } else {
        pad_len = 64 - espaco + 56;
    }
    
    // Adiciona os bytes de padding (zeros)
    for (i = 1; i < pad_len; i++) {
        padding[i] = 0;
    }
    
    // Atualiza com o padding
    sha256_update(ctx, padding, pad_len);
    
    // Adiciona o comprimento em bits (64 bits, big-endian)
    for (i = 7; i >= 0; i--) {
        uint8_t byte = (contador_bits >> (i * 8)) & 0xFF;
        sha256_update(ctx, &byte, 1);
    }
    
    // Converte o estado final para bytes
    for (i = 0; i < 8; i++) {
        saida[i*4]   = (ctx->estado[i] >> 24) & 0xFF;
        saida[i*4+1] = (ctx->estado[i] >> 16) & 0xFF;
        saida[i*4+2] = (ctx->estado[i] >> 8) & 0xFF;
        saida[i*4+3] = ctx->estado[i] & 0xFF;
    }
}

static void sha256(const uint8_t *mensagem, size_t tamanho, uint8_t *saida) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, mensagem, tamanho);
    sha256_final(&ctx, saida);
}

// ==================== FUNÇÕES DO VERIFICADOR ====================

void hash_to_string(const uint8_t *hash, char *output) {
    for (int i = 0; i < 32; i++) {
        sprintf(output + (i * 2), "%02x", hash[i]);
    }
    output[64] = '\0';
}

int string_to_hash(const char *str, uint8_t *hash) {
    if (strlen(str) != 64) {
        return 0;
    }
    
    for (int i = 0; i < 32; i++) {
        unsigned int byte;
        if (sscanf(str + (i * 2), "%02x", &byte) != 1) {
            return 0;
        }
        hash[i] = (uint8_t)byte;
    }
    return 1;
}

int calcular_hash_arquivo(const char *nome_arquivo, uint8_t *hash) {
    FILE *arquivo = fopen(nome_arquivo, "rb");
    if (arquivo == NULL) {
        printf("Erro: Não foi possível abrir o arquivo '%s'\n", nome_arquivo);
        return 0;
    }
    
    SHA256_CTX ctx;
    sha256_init(&ctx);
    
    uint8_t buffer[BUFFER_SIZE];
    size_t bytes_lidos;
    
    while ((bytes_lidos = fread(buffer, 1, BUFFER_SIZE, arquivo)) > 0) {
        sha256_update(&ctx, buffer, bytes_lidos);
    }
    
    sha256_final(&ctx, hash);
    fclose(arquivo);
    
    return 1;
}

int gerar_hash(const char *nome_arquivo) {
    uint8_t hash[32];
    char hash_string[65];
    char arquivo_hash[256];
    
    printf("\n=== Gerando hash do arquivo ===\n");
    printf("Arquivo: %s\n", nome_arquivo);
    
    if (!calcular_hash_arquivo(nome_arquivo, hash)) {
        return 0;
    }
    
    hash_to_string(hash, hash_string);
    printf("Hash SHA256: %s\n", hash_string);
    
    snprintf(arquivo_hash, sizeof(arquivo_hash), "%s.hash", nome_arquivo);
    
    FILE *hash_file = fopen(arquivo_hash, "w");
    if (hash_file == NULL) {
        printf("Erro: Não foi possível criar o arquivo '%s'\n", arquivo_hash);
        return 0;
    }
    
    fprintf(hash_file, "%s", hash_string);
    fclose(hash_file);
    
    printf("Hash salvo em: %s\n", arquivo_hash);
    return 1;
}

int verificar_integridade(const char *nome_arquivo, const char *hash_fornecido) {
    uint8_t hash_calculado[32];
    uint8_t hash_recebido[32];
    char hash_calculado_string[65];
    
    printf("\n=== Verificando integridade do arquivo ===\n");
    printf("Arquivo: %s\n", nome_arquivo);
    printf("Hash fornecido: %s\n", hash_fornecido);
    
    if (!string_to_hash(hash_fornecido, hash_recebido)) {
        printf("Erro: Hash fornecido é inválido (deve ter 64 caracteres hexadecimais)\n");
        return 0;
    }
    
    if (!calcular_hash_arquivo(nome_arquivo, hash_calculado)) {
        return 0;
    }
    
    hash_to_string(hash_calculado, hash_calculado_string);
    printf("Hash calculado: %s\n", hash_calculado_string);
    
    if (memcmp(hash_calculado, hash_recebido, 32) == 0) {
        printf("\n✅ RESULTADO: ARQUIVO AUTÊNTICO!\n");
        printf("O arquivo não foi modificado.\n");
        return 1;
    } else {
        printf("\n❌ RESULTADO: ARQUIVO NÃO AUTÊNTICO!\n");
        printf("O arquivo foi modificado ou corrompido.\n");
        return 0;
    }
}

void modo_interativo() {
    int opcao;
    char nome_arquivo[256];
    char hash_string[65];
    
    do {
        printf("\n=== SISTEMA DE VERIFICAÇÃO DE INTEGRIDADE ===\n");
        printf("1. Gerar hash de um arquivo\n");
        printf("2. Verificar integridade de um arquivo\n");
        printf("3. Sair\n");
        printf("Escolha uma opção: ");
        scanf("%d", &opcao);
        getchar();
        
        switch(opcao) {
            case 1:
                printf("Digite o nome do arquivo: ");
                fgets(nome_arquivo, sizeof(nome_arquivo), stdin);
                nome_arquivo[strcspn(nome_arquivo, "\n")] = 0;
                gerar_hash(nome_arquivo);
                break;
                
            case 2:
                printf("Digite o nome do arquivo: ");
                fgets(nome_arquivo, sizeof(nome_arquivo), stdin);
                nome_arquivo[strcspn(nome_arquivo, "\n")] = 0;
                
                printf("Digite o hash SHA256 (64 caracteres hexadecimais): ");
                fgets(hash_string, sizeof(hash_string), stdin);
                hash_string[strcspn(hash_string, "\n")] = 0;
                
                verificar_integridade(nome_arquivo, hash_string);
                break;
                
            case 3:
                printf("Encerrando...\n");
                break;
                
            default:
                printf("Opção inválida!\n");
        }
    } while(opcao != 3);
}

void modo_comando(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Uso:\n");
        printf("  Para gerar hash: %s gerar <arquivo>\n", argv[0]);
        printf("  Para verificar: %s verificar <arquivo> <hash>\n", argv[0]);
        printf("  Modo interativo: %s\n", argv[0]);
        return;
    }
    
    if (strcmp(argv[1], "gerar") == 0 && argc == 3) {
        gerar_hash(argv[2]);
    } 
    else if (strcmp(argv[1], "verificar") == 0 && argc == 4) {
        verificar_integridade(argv[2], argv[3]);
    }
    else {
        printf("Comando inválido!\n");
        printf("Exemplos:\n");
        printf("  %s gerar documento.pdf\n", argv[0]);
        printf("  %s verificar documento.pdf 7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069\n", argv[0]);
    }
}

int main(int argc, char *argv[]) {
    printf("==========================================\n");
    printf("=   VERIFICADOR DE INTEGRIDADE SHA256    =\n");
    printf("==========================================\n");
    
    if (argc == 1) {
        modo_interativo();
    } else {
        modo_comando(argc, argv);
    }
    
    return 0;
}