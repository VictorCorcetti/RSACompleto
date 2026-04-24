#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <math.h>

//funçao para testar primalidade
int primo(long long int n);

//funçao algoritmo de euclides otimizado;
long long int mdc(long long int a, long long int b);

//funçao para gerar chave;
void gerarChave();

//funçao para descriptografar com chave privada;
void decrypt();

//funçao para criptografar com chave publica;
void encrypt();

//funçao para exponenciaçao modular;
long long int expMod(long long int base, long long int expoente, long long int modulo);

//funçao para multiplicaçao modular segura
long long int multMod(long long int a, long long int b, long long int mod);

//funçao euclides extendido
void euclidesExt(long long int a, long long int b, long long int *x, long long int *y);

int main() {
    printf("\nBem-vindo ao algoritmo de Criptografia RSA. Selecione o que deve ser feito:\n1 - Gerar Chave\n2 - Criptografar\n3 - Descriptografar\n");
    int opcao;
    scanf("%d", &opcao);
    switch(opcao) {
        case 1:
            gerarChave();
            break;
        case 2:
            encrypt();
            break;
        case 3:
            decrypt();
            break;
    }
    return 0;
}

int primo(long long int n) {
    long long int limite = ceil((double) sqrt(n));

    if(n == 2) return 1;
    if(n % 2 == 0) return 0;
    int i = 3;
    while(i <= limite) {
        if(n % i == 0) return 0;
        i += 2;
    }

    return 1;
}

void gerarChave() {
    long long int p, q, n, phi, e, d;
    printf("\nDigite p e q desejados.\np: ");
    scanf("%lld", &p);
    if(primo(p) != 1) {
        do {
            printf("Digite um p primo!\np: ");
            scanf("%lld", &p);
        } while(primo(p) != 1);
    }
    printf("q: ");
    scanf("%lld", &q);
    if(primo(q) != 1) {
        do {
            printf("Digite um q primo!\nq: ");
            scanf("%lld", &q);
        } while(primo(q) != 1);
    }

    n = p*q;

    //calculo de phi
    phi = (p-1)*(q-1);

    printf("\nDigite o e desejado (coprimo a phi).\ne: ");
    scanf("%lld", &e);
    if(mdc(phi, e) != 1) {
        do {
            printf("Mdc incompativel. Digite outro e: ");
            scanf("%lld", &e);
        } while(mdc(phi, e) != 1);
    }
    
    //descobrir d
    long long int x, y;
    euclidesExt(e, phi, &x, &y);
    if (x < 0) x += phi; //garantia de um inverso positivo
    d = x;

    //salvar em arquivo
    FILE * publica = fopen("chavePub.txt", "w");
    fprintf(publica, "%lld %lld", n, e);
    fclose(publica);
    //limpeza de ponteiro
    publica = NULL;
    FILE * privada = fopen("chavePriv.txt", "w");
    fprintf(privada, "%lld %lld", n, d);
    fclose(privada);
    //limpeza de ponteiro
    privada = NULL;
}

long long int mdc(long long int a, long long int b) {
    while(b != 0) {
        long long int aux = b;
        b = a%b;
        a = aux;
    }
    return a;
}

// FUNÇÃO PARA MULTIPLICAÇÃO SEGURA DE LONG LONG INT (CORRIGIDA)
long long int multMod(long long int a, long long int b, long long int mod) {
    long long int res = 0;
    a %= mod;
    while (b > 0) {
        if (b % 2 == 1) {
            //soma modular segura
            res += a;
            if (res >= mod) res -= mod;
        }
        
        //dobro modular seguro
        a += a;
        if (a >= mod) a -= mod;

        b /= 2;
    }
    return res;
}

// FUNÇÃO EXPMOD CORRIGIDA (CHAMA multMod)
long long int expMod(long long int base, long long int expoente, long long int modulo) {
    long long int resultado = 1;
    base = base % modulo;
    while(expoente > 0) {
        if(expoente % 2 != 0) {
            resultado = multMod(resultado, base, modulo);
        }
    
        base = multMod(base, base, modulo);
        expoente /= 2;
    }
    return resultado;
}

// EUCLIDES ESTENDIDO (ITERATIVO E SEGURO)
void euclidesExt(long long int a, long long int b, long long int *x, long long int *y) {
    long long int x_ant = 1, x_atual = 0;
    long long int y_ant = 0, y_atual = 1;

    while (b != 0) {
        long long int q = a / b;
        
        long long int temp_a = a % b;
        a = b;
        b = temp_a;

        long long int temp_x = x_ant - q * x_atual;
        x_ant = x_atual;
        x_atual = temp_x;

        long long int temp_y = y_ant - q * y_atual;
        y_ant = y_atual;
        y_atual = temp_y;
    }

    *x = x_ant;
    *y = y_ant;
    return;
}

void encrypt() {
    //limpeza de buffer para garantir leitura correta
    while(getchar() != '\n');

    printf("\nDigite a mensagem a ser criptografada.\n");
    char mensagem[2000];
    fgets(mensagem, 2000, stdin);
    //remoçao do enter da string
    mensagem[strcspn(mensagem, "\n")] = '\0';
    //conversao para sempre minusculas
    for(int i = 0; mensagem[i] != '\0'; i++) mensagem[i] = tolower(mensagem[i]);
    
    long long int n, e;
    printf("Digite a chave publica.\nn: ");
    scanf("%lld", &n);
    printf("e: ");
    scanf("%lld", &e);

    while(getchar() != '\n');
    
    //criando novo arquivo para mensagem criptografada
    FILE * criptografada = fopen("msgCript.txt", "w");

    //iteraçao sobre cada letra
    for(int i = 0; mensagem[i] != '\0'; i++) {
        char letra = mensagem[i];
        long long int valor;
        if (letra >= 'a' && letra <= 'z') {
            //conversão de cada letra em um numero
            valor = (letra - 'a') + 2;
        } else valor = 28; //espaço
        
        //escrita da mensagem criptografada
        if (mensagem[i+1] != '\0') fprintf(criptografada, "%lld ", expMod(valor, e, n));
        else fprintf(criptografada, "%lld", expMod(valor, e, n));
    }
    
    fclose(criptografada);
    criptografada = NULL;

    return;
}

void decrypt() {
    //limpeza de buffer para garantir leitura correta
    while(getchar() != '\n');

    //o código a seguir seria necessário se já não tivéssemos criado uma dupla de chaves antes
    //como este não é o caso, o programa poderá ler a chave privada da dupla já gerada
    /*
    printf("Digite as credenciais:\np: ");
    long long int p, q, e, phi, d, n;
    scanf("%lld", &p);
    printf("q: ");
    scanf("%lld", &q);
    printf("e: ");
    scanf("%lld", &e);
    n = p*q;

    //calculo de phi
    phi = (p-1)*(q-1);
    
    //descobrir d
    long long int x, y;
    euclidesExt(e, phi, &x, &y);
    if (x < 0) x += phi; //garantia de um inverso positivo
    d = x;

    //salvar n e d para descriptografia
    FILE * chavePriv = fopen("chavePriv.txt", "w");
    fprintf(chavePriv, "%lld %lld", n, d);
    fclose(chavePriv);
    chavePriv = NULL;
    */

    printf("\nLendo chave privada gerada anteriormente...\n");
    FILE * chavePriv;
    //garantia de que o arquivo está no diretório
    if((chavePriv = fopen("chavePriv.txt", "r")) == NULL) {
        printf("Erro na leitura. Cadastre outra chave!\n");
        printf("\nDigite as credenciais:\np: ");
        long long int p, q, e, phi, d, n;
        scanf("%lld", &p);
        if(primo(p) != 1) {
            do {
                printf("Digite um p primo!\np: ");
                scanf("%lld", &p);
            } while(primo(p) != 1);
        }
        printf("q: ");
        scanf("%lld", &q);
        if(primo(q) != 1) {
            do {
                printf("Digite um q primo!\nq: ");
                scanf("%lld", &q);
            } while(primo(q) != 1);
        }

        n = p*q;

        //calculo de phi
        phi = (p-1)*(q-1);

        printf("e: ");
        scanf("%lld", &e);
        if(mdc(phi, e) != 1) {
            do {
                printf("Mdc incompativel. Digite outro e: ");
                scanf("%lld", &e);
            } while(mdc(phi, e) != 1);
        }
        
        //descobrir d
        long long int x, y;
        euclidesExt(e, phi, &x, &y);
        if (x < 0) x += phi; //garantia de um inverso positivo
        d = x;

        while(getchar() != '\n');

        printf("\nDigite o nome do arquivo que contem a mensagem a ser descriptografada: ");
        char arquivoMensagem[100];
        scanf("%s", &arquivoMensagem);
        FILE * arquivoMsg = fopen(arquivoMensagem, "r");

        //iteraçao sobre cada bloco de numeros para operação de decriptação
        FILE * msgConv = fopen("msgConv.txt", "w");
        long long int bloco;
        while(fscanf(arquivoMsg, "%lld", &bloco) == 1) {
            bloco = expMod(bloco, d, n);
            fprintf(msgConv, "%lld ", bloco);
        }

        fclose(arquivoMsg);
        arquivoMsg = NULL;
        fclose(msgConv);
        msgConv = fopen("msgConv.txt", "r");

        //transformando cada numero em letra
        int conversao;
        char mensagem[500];
        int i = 0;
        while(fscanf(msgConv, "%d", &conversao) == 1) {
            if(conversao == 28) mensagem[i] = ' ';
            else mensagem[i] = (conversao - 2) + 'a';
            i++;
        }

        fclose(msgConv);
        msgConv = NULL;
        remove("msgConv.txt");

        mensagem[i] = '\0'; //fechamento da string para garantir funcionalidade do codigo;

        //salvamento da mensagem em um arquivo
        FILE * msgFinal = fopen("msgFinal.txt", "w");
        fprintf(msgFinal, "%s", mensagem);
        fclose(msgFinal);
        msgFinal = NULL;

        printf("%s", mensagem);

        return;
    } else {
        long long int n, d;
        fscanf(chavePriv, "%lld %lld", &n, &d);
        //fechando arquivo pós leitura
        fclose(chavePriv);
        chavePriv = NULL;

        while(getchar() != '\n');

        printf("\nDigite o nome do arquivo que contem a mensagem a ser descriptografada: ");
        char arquivoMensagem[100];
        scanf("%s", &arquivoMensagem);
        FILE * arquivoMsg = fopen(arquivoMensagem, "r");

        //iteraçao sobre cada bloco de numeros para operação de decriptação
        FILE * msgConv = fopen("msgConv.txt", "w");
        long long int bloco;
        while(fscanf(arquivoMsg, "%lld", &bloco) == 1) {
            bloco = expMod(bloco, d, n);
            fprintf(msgConv, "%lld ", bloco);
        }

        fclose(arquivoMsg);
        arquivoMsg = NULL;
        fclose(msgConv);
        msgConv = fopen("msgConv.txt", "r");

        //transformando cada numero em letra
        int conversao;
        char mensagem[500];
        int i = 0;
        while(fscanf(msgConv, "%d", &conversao) == 1) {
            if(conversao == 28) mensagem[i] = ' ';
            else mensagem[i] = (conversao - 2) + 'a';
            i++;
        }

        fclose(msgConv);
        msgConv = NULL;
        remove("msgConv.txt");

        mensagem[i] = '\0'; //fechamento da string para garantir funcionalidade do codigo;

        //salvamento da mensagem em um arquivo
        FILE * msgFinal = fopen("msgFinal.txt", "w");
        fprintf(msgFinal, "%s", mensagem);
        fclose(msgFinal);
        msgFinal = NULL;

        printf("%s", mensagem);

        return;
    }
}