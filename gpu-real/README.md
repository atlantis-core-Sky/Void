# void v146 — paquete GPU real

Bro, esto es pa' cerrar C12 con dispatch de
verdad, no con emision verificada: el zip
`void-gpu-v146.zip` trae 3 kernels SPIR-V
emitidos por void (suma i32 de `eco/gpu-spirv`,
matmul f32 de `eco/gpu2-spirv`, matmul f16
empaquetado de `eco/gpu3-spirv`), sus gemelos
PTX sm_80 (`gpu-ptx`, `gpu2-ptx`, `gpu3-ptx`),
las especificaciones binarias VOID-GPU que los
generaron, su manifiesto de hashes y un
corredor que solo declara `gpu_real: true`
tras despachar en una GPU Vulkan real y leer
resultados exactos.

## En la PC (Iris Xe, Linux Mint)

```bash
unzip -o void-gpu-v146.zip
cd void-gpu
python3 corre-gpu.py
```

Necesita el driver Vulkan de Mesa instalado
(`libvulkan1` y `mesa-vulkan-drivers`; el
paquete `vulkan-tools` da `vulkaninfo` pa'
diagnosticar, pero el corredor no lo exige:
enumera el driver por la propia API). Solo
biblioteca estandar de Python: Vulkan se llama
por ctypes contra la libvulkan del sistema.

## En el telefono (Adreno, Termux)

```bash
cd ~
unzip -o void-gpu-v146.zip
cd void-gpu
python3 corre-gpu.py
```

Si Termux no ve el driver Vulkan de Android
(`libvulkan.so` del sistema no siempre se
expone a Termux), sale 9 declarandolo; no se
finge. La ruta segura pa' C12 es la PC.

## Que hace el corredor

- Verifica bytes y sha256 de cada archivo
  contra `MANIFIESTO-GPU.json` antes de cargar
  Vulkan: hash alterado sale 9 sin dispatch.
- Detecta `vulkaninfo` si existe y enumera los
  dispositivos fisicos por la API con nombre,
  tipo, vendor/device id, version de driver y
  de API. Un dispositivo CPU/software
  (llvmpipe, lavapipe, SwiftShader) se rechaza
  como no real aunque despache.
- Con GPU real crea device y cola compute,
  liga buffers storage set 0 bindings 0/1/2,
  despacha cada kernel (grid y bloque segun su
  contrato), espera fence con timeout y exige
  el resultado exacto byte a byte. Tiempos
  mediana de dispatch+espera por kernel.
- Deja `recibo-gpu.json` con dispositivo,
  hashes y resultados; ese archivo es el
  recibo pa' mandar de vuelta.

## Honesto

- Sin GPU real sale 9 sin fingir. Con
  `--simulado` corre la semantica en CPU y el
  recibo declara `gpu_real: false`,
  `modo: simulado`; eso no cierra C12.
- Los PTX viajan con su hash pa' NVIDIA, pero
  este corredor Vulkan no los ejecuta y el
  recibo lo declara (`ejecutado: false`).
- C12 se cierra solo con un `recibo-gpu.json`
  `gpu_real: true` de hardware real cuyos
  hashes calcen con `MANIFIESTO-GPU.json`.
- Sin privadas ni red: los kernels no piden
  llaves de disco/red pa' correr; las llaves
  ya mandaron al emitirlos en signos.
