// void v119: anfitrion Node del benchmark WASM.
// Uso: node bench/corre_wasm.js tareas.wasm
//      documento.json reps_fib reps_primos
//      reps_iam reps_json
// Imprime un JSON con salida y mediana/min ms
// por tarea, medido en proceso caliente (sin
// arranque de Node ni compilacion del modulo;
// esos costos se miden aparte en el runner).
// Sin emojis.
const fs = require("fs");

const [wasmRuta, jsonRuta, ...repsTxt] =
  process.argv.slice(2);
const reps = repsTxt.map(Number);

function mediana(xs) {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

function mide(fn, n) {
  const tiempos = [];
  let salida;
  for (let i = 0; i < n; i++) {
    const t0 = process.hrtime.bigint();
    salida = fn();
    const t1 = process.hrtime.bigint();
    tiempos.push(Number(t1 - t0) / 1e6);
  }
  return {
    salida,
    mediana_ms: mediana(tiempos),
    min_ms: Math.min(...tiempos),
    reps: n,
  };
}

(async () => {
  const bytes = fs.readFileSync(wasmRuta);
  const t0 = process.hrtime.bigint();
  const { instance } =
    await WebAssembly.instantiate(bytes, {});
  const t1 = process.hrtime.bigint();
  const ex = instance.exports;
  const memoria = new Uint8Array(ex.memory.buffer);
  const doc = fs.readFileSync(jsonRuta);
  memoria.set(doc, ex.buf_ptr());
  const vista = new DataView(ex.memory.buffer);
  const leeOut = (n) => {
    const base = ex.out_ptr();
    const valores = [];
    for (let i = 0; i < n; i++) {
      valores.push(
        Number(vista.getBigUint64(base + i * 8,
                                  true)));
    }
    return valores;
  };
  // Calentamiento corto, fuera de la medicion.
  ex.fib(20n);
  ex.json_scan(BigInt(doc.length));
  const resultado = {
    instantiate_ms: Number(t1 - t0) / 1e6,
    fib: mide(() => [Number(ex.fib(25n))], reps[0]),
    primos: mide(
      () => [Number(ex.primos(10000000n))], reps[1]),
    iam: mide(() => {
      ex.iam(10000000n);
      return leeOut(2);
    }, reps[2]),
    json: mide(() => {
      const codigo = ex.json_scan(BigInt(doc.length));
      if (codigo !== 0) throw new Error("json " + codigo);
      return leeOut(3);
    }, reps[3]),
  };
  console.log(JSON.stringify(resultado));
})();
