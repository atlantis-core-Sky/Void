/* void v119: tareas WASM equivalentes.
   Se compila con clang --target=wasm32 -O2
   -nostdlib, sin imports: el anfitrion (Node)
   escribe el documento JSON en buf y lee out.
   Mismos algoritmos que void y Python; el
   escaner JSON es el mismo subconjunto que
   bench/json.signos (claves id/riesgo/activo,
   enteros sin signo y true/false, orden libre,
   duplicada = ultima gana, ausente = 0, fuera
   del subconjunto devuelve 9). Sin emojis. */
typedef unsigned long long u64;
typedef unsigned char u8;

static u8 criba[10000000];
static u8 buf[4194304];
static u64 out[3];

u8 *buf_ptr(void) { return buf; }
u64 *out_ptr(void) { return out; }

u64 fib(u64 n) {
    if (n < 2) return n;
    return fib(n - 1) + fib(n - 2);
}

u64 primos(u64 n) {
    for (u64 i = 0; i < n; i++) criba[i] = 1;
    if (n > 0) criba[0] = 0;
    if (n > 1) criba[1] = 0;
    for (u64 i = 2; i * i < n; i++) {
        if (criba[i]) {
            for (u64 j = i * i; j < n; j += i)
                criba[j] = 0;
        }
    }
    u64 cuenta = 0;
    for (u64 i = 0; i < n; i++) cuenta += criba[i];
    return cuenta;
}

void iam(u64 n) {
    u64 x = 88172645463325252ULL;
    u64 cuenta = 0, suma = 0;
    for (u64 i = 0; i < n; i++) {
        x = x * 6364136223846793005ULL
            + 1442695040888963407ULL;
        x ^= x >> 33;
        if (x % 101 >= 81) {
            cuenta++;
            suma += i;
        }
    }
    out[0] = cuenta;
    out[1] = suma;
}

static int es_ws(u8 c) {
    return c == 32 || c == 10 || c == 13 || c == 9;
}

static int clave_es(const u8 *k, u64 largo,
                    const char *texto, u64 n) {
    if (largo != n) return 0;
    for (u64 i = 0; i < n; i++)
        if (k[i] != (u8)texto[i]) return 0;
    return 1;
}

/* Estados: 0 antes, 1 arreglo, 2 objeto,
   3 cerrado, 4 tras objeto, 5 tras coma de
   arreglo, 6 tras valor, 7 tras coma de objeto.
   Devuelve 0 y deja cuenta/filtrada/suma_riesgo
   en out, o 9 fuera del subconjunto. */
int json_scan(u64 largo) {
    u64 p = 0, cuenta = 0, filtrada = 0;
    u64 suma_riesgo = 0;
    u64 id = 0, riesgo = 0, activo = 0;
    int estado = 0;
    while (p < largo) {
        u8 c = buf[p];
        if (es_ws(c)) { p++; continue; }
        if (c == '[') {
            if (estado != 0) return 9;
            estado = 1; p++; continue;
        }
        if (c == ']') {
            if (estado != 1 && estado != 4) return 9;
            estado = 3; p++; continue;
        }
        if (c == '{') {
            if (estado != 1 && estado != 5) return 9;
            estado = 2;
            id = riesgo = activo = 0;
            p++; continue;
        }
        if (c == '}') {
            if (estado != 2 && estado != 6) return 9;
            estado = 4;
            cuenta++;
            if (suma_riesgo > ~0ULL - riesgo)
                return 9;
            suma_riesgo += riesgo;
            if (activo && riesgo > 80) {
                if (filtrada > ~0ULL - id)
                    return 9;
                filtrada += id;
            }
            p++; continue;
        }
        if (c == ',') {
            if (estado == 4) estado = 5;
            else if (estado == 6) estado = 7;
            else return 9;
            p++; continue;
        }
        if (c != '"') return 9;
        if (estado != 2 && estado != 7) return 9;
        p++;
        u64 inicio = p;
        while (p < largo && buf[p] != '"') p++;
        if (p >= largo) return 9;
        u64 klargo = p - inicio;
        if (klargo > 16) return 9;
        int tipo;
        if (clave_es(buf + inicio, klargo, "id", 2))
            tipo = 0;
        else if (clave_es(buf + inicio, klargo,
                          "riesgo", 6))
            tipo = 1;
        else if (clave_es(buf + inicio, klargo,
                          "activo", 6))
            tipo = 2;
        else return 9;
        p++;
        while (p < largo && es_ws(buf[p])) p++;
        if (p >= largo || buf[p] != ':') return 9;
        p++;
        while (p < largo && es_ws(buf[p])) p++;
        if (p >= largo) return 9;
        u64 valor;
        int es_bool;
        if (buf[p] == 't' || buf[p] == 'f') {
            const char *lit = buf[p] == 't'
                ? "true" : "false";
            u64 n = buf[p] == 't' ? 4 : 5;
            if (p + n > largo) return 9;
            for (u64 i = 0; i < n; i++)
                if (buf[p + i] != (u8)lit[i])
                    return 9;
            valor = buf[p] == 't' ? 1 : 0;
            es_bool = 1;
            p += n;
        } else if (buf[p] >= '0' && buf[p] <= '9') {
            valor = 0;
            if (buf[p] == '0' && p + 1 < largo
                && buf[p + 1] >= '0'
                && buf[p + 1] <= '9')
                return 9;
            while (p < largo && buf[p] >= '0'
                   && buf[p] <= '9') {
                u64 d = buf[p] - '0';
                if (valor > 1844674407370955161ULL
                    || (valor
                        == 1844674407370955161ULL
                        && d > 5))
                    return 9;
                valor = valor * 10 + d;
                p++;
            }
            es_bool = 0;
        } else return 9;
        if (tipo == 2) {
            if (!es_bool) return 9;
            activo = valor;
        } else {
            if (es_bool) return 9;
            if (tipo == 0) id = valor;
            else riesgo = valor;
        }
        estado = 6;
    }
    if (estado != 3) return 9;
    out[0] = cuenta;
    out[1] = filtrada;
    out[2] = suma_riesgo;
    return 0;
}
