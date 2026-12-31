#!/usr/bin/env python3
# void v146: corredor GPU real pa' hardware
# de verdad (Iris Xe Vulkan en la PC o Adreno
# en el telefono). Solo biblioteca estandar:
# Vulkan se llama por ctypes contra libvulkan
# del sistema, sin paquetes. Verifica los
# hashes de MANIFIESTO-GPU.json antes de
# cargar Vulkan o correr nada; hash alterado
# sale 9 sin dispatch. Solo declara
# gpu_real=true si enumera un dispositivo
# fisico que no es CPU/software (llvmpipe,
# lavapipe y SwiftShader se rechazan como no
# reales), crea device/cola compute, despacha
# los 3 kernels SPIR-V emitidos por void
# (suma i32, matmul f32, matmul f16) con
# buffers storage set 0 bindings 0/1/2 y el
# resultado leido de vuelta calza exacto byte
# a byte contra el esperado. Sin GPU real
# sale 9 fail-closed sin fingir; con
# --simulado corre la semantica en CPU y el
# recibo declara gpu_real=false, modo
# simulado (no cierra C12). Los gemelos PTX
# viajan en el paquete con su hash pero este
# corredor Vulkan no los ejecuta y lo declara.
# Sin emojis.
import ctypes, ctypes.util, hashlib, json, os
import platform, shutil, statistics, struct
import subprocess, sys, time

VERSION = 146
SOFTWARE = ("llvmpipe", "lavapipe",
            "swiftshader", "software rasterizer")


def sha256_de(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536),
                           b""):
            h.update(bloque)
    return h.hexdigest()


# --- casos: datos deterministas, esperado exacto ---
def caso_suma():
    n = 4096
    x = [i - 2048 for i in range(n)]
    y = [3 * i - 1000 for i in range(n)]
    esp = [a + b for a, b in zip(x, y)]
    return {
        "nombre": "suma-i32", "spv": "kernels/suma-i32.spv",
        "ptx": "kernels/suma-i32.ptx",
        "spec": "specs/suma-i32.bin",
        "grid": (16, 1, 1), "bloque": "256x1x1",
        "x": struct.pack(f"<{n}i", *x),
        "y": struct.pack(f"<{n}i", *y),
        "esperado": struct.pack(f"<{n}i", *esp),
        "simula": lambda: struct.pack(
            f"<{n}i",
            *[x[i] + y[i] for i in range(n)]),
    }


def caso_matmul_f32():
    m = n = k = 64
    a = [((i % 7) - 3) * 0.5 for i in range(m * k)]
    b = [((i % 5) - 2) * 0.25 for i in range(k * n)]
    esp = []
    for fila in range(m):
        for col in range(n):
            s = 0.0
            for kk in range(k):
                s += a[fila * k + kk] * b[kk * n + col]
            esp.append(s)
    return {
        "nombre": "matmul-f32",
        "spv": "kernels/matmul-f32.spv",
        "ptx": "kernels/matmul-f32.ptx",
        "spec": "specs/matmul-f32.bin",
        "grid": (16, 1, 1), "bloque": "256x1x1",
        "x": struct.pack(f"<{m * k}f", *a),
        "y": struct.pack(f"<{k * n}f", *b),
        "esperado": struct.pack(f"<{m * n}f", *esp),
        "simula": lambda: struct.pack(
            f"<{m * n}f",
            *[sum(a[f * k + kk] * b[kk * n + c]
                  for kk in range(k))
              for f in range(m) for c in range(n)]),
    }


def caso_matmul_f16():
    m = n = k = 32
    a = [((i % 5) - 2) * 0.5 for i in range(m * k)]
    b = [((i % 3) - 1) * 1.0 for i in range(k * n)]

    def empaqueta(valores):
        palabras = []
        for i in range(0, len(valores), 2):
            bajo = struct.unpack(
                "<H", struct.pack("<e", valores[i]))[0]
            alto = 0
            if i + 1 < len(valores):
                alto = struct.unpack(
                    "<H",
                    struct.pack("<e", valores[i + 1]))[0]
            palabras.append(bajo | (alto << 16))
        return struct.pack(f"<{len(palabras)}I",
                           *palabras)

    esp = []
    for fila in range(m):
        for col in range(n):
            s = 0.0
            for kk in range(k):
                s += a[fila * k + kk] * b[kk * n + col]
            esp.append(s)
    return {
        "nombre": "matmul-f16",
        "spv": "kernels/matmul-f16.spv",
        "ptx": "kernels/matmul-f16.ptx",
        "spec": "specs/matmul-f16.bin",
        "grid": (2, 2, 1), "bloque": "16x16x1",
        "x": empaqueta(a), "y": empaqueta(b),
        "esperado": struct.pack(f"<{m * n}f", *esp),
        "simula": lambda: struct.pack(
            f"<{m * n}f",
            *[sum(a[f * k + kk] * b[kk * n + c]
                  for kk in range(k))
              for f in range(m) for c in range(n)]),
    }


CASOS = (caso_suma, caso_matmul_f32,
         caso_matmul_f16)


def info_vulkaninfo():
    ruta = shutil.which("vulkaninfo")
    datos = {"presente": bool(ruta),
             "ruta": ruta, "dispositivos": []}
    if not ruta:
        return datos
    try:
        r = subprocess.run(
            [ruta, "--summary"], capture_output=True,
            text=True, timeout=20)
        for linea in r.stdout.splitlines():
            limpia = linea.strip()
            if limpia.startswith("deviceName"):
                nombre = limpia.split("=", 1)[-1].strip()
                if nombre:
                    datos["dispositivos"].append(nombre)
    except (OSError, subprocess.TimeoutExpired):
        datos["error"] = "vulkaninfo no respondio"
    return datos


class FallaGpu(Exception):
    pass


# --- Vulkan minimo por ctypes (core 1.1+) ---
U32 = ctypes.c_uint32
U64 = ctypes.c_uint64
PTR = ctypes.c_void_p


class AppInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("pApplicationName", ctypes.c_char_p),
                ("applicationVersion", U32),
                ("pEngineName", ctypes.c_char_p),
                ("engineVersion", U32),
                ("apiVersion", U32)]


class InstanceCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32),
                ("pApplicationInfo", PTR),
                ("enabledLayerCount", U32),
                ("ppEnabledLayerNames", PTR),
                ("enabledExtensionCount", U32),
                ("ppEnabledExtensionNames", PTR)]


class DeviceProps(ctypes.Structure):
    _fields_ = [("apiVersion", U32),
                ("driverVersion", U32),
                ("vendorID", U32), ("deviceID", U32),
                ("deviceType", U32),
                ("deviceName", ctypes.c_char * 256),
                ("resto", ctypes.c_ubyte * 1024)]


class QueueFamilyProps(ctypes.Structure):
    _fields_ = [("queueFlags", U32),
                ("queueCount", U32),
                ("timestampValidBits", U32),
                ("minGranularity", U32 * 3)]


class DeviceQueueCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32),
                ("queueFamilyIndex", U32),
                ("queueCount", U32),
                ("pQueuePriorities", PTR)]


class DeviceCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32),
                ("queueCreateInfoCount", U32),
                ("pQueueCreateInfos", PTR),
                ("enabledLayerCount", U32),
                ("ppEnabledLayerNames", PTR),
                ("enabledExtensionCount", U32),
                ("ppEnabledExtensionNames", PTR),
                ("pEnabledFeatures", PTR)]


class BufferCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32), ("size", U64),
                ("usage", U32),
                ("sharingMode", U32),
                ("queueFamilyIndexCount", U32),
                ("pQueueFamilyIndices", PTR)]


class MemoryRequirements(ctypes.Structure):
    _fields_ = [("size", U64), ("alignment", U64),
                ("memoryTypeBits", U32)]


class MemoryAllocateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("allocationSize", U64),
                ("memoryTypeIndex", U32)]


class MemoryType(ctypes.Structure):
    _fields_ = [("propertyFlags", U32),
                ("heapIndex", U32)]


class MemoryProps(ctypes.Structure):
    _fields_ = [("memoryTypeCount", U32),
                ("memoryTypes", MemoryType * 32),
                ("memoryHeapCount", U32),
                ("resto", ctypes.c_ubyte * 512)]


class ShaderModuleCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32), ("codeSize",
                ctypes.c_size_t), ("pCode", PTR)]


class DescSetLayoutBinding(ctypes.Structure):
    _fields_ = [("binding", U32),
                ("descriptorType", U32),
                ("descriptorCount", U32),
                ("stageFlags", U32),
                ("pImmutableSamplers", PTR)]


class DescSetLayoutCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32), ("bindingCount", U32),
                ("pBindings", PTR)]


class PipelineLayoutCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32),
                ("setLayoutCount", U32),
                ("pSetLayouts", PTR),
                ("pushConstantRangeCount", U32),
                ("pPushConstantRanges", PTR)]


class ShaderStageCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32), ("stage", U32),
                ("module", U64),
                ("pName", ctypes.c_char_p),
                ("pSpecializationInfo", PTR)]


class ComputePipelineCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32),
                ("stage", ShaderStageCreateInfo),
                ("layout", U64),
                ("basePipelineHandle", U64),
                ("basePipelineIndex", ctypes.c_int32)]


class DescPoolSize(ctypes.Structure):
    _fields_ = [("type", U32),
                ("descriptorCount", U32)]


class DescPoolCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32), ("maxSets", U32),
                ("poolSizeCount", U32),
                ("pPoolSizes", PTR)]


class DescSetAllocateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("descriptorPool", U64),
                ("descriptorSetCount", U32),
                ("pSetLayouts", PTR)]


class DescBufferInfo(ctypes.Structure):
    _fields_ = [("buffer", U64), ("offset", U64),
                ("range", U64)]


class WriteDescSet(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("dstSet", U64),
                ("dstBinding", U32),
                ("dstArrayElement", U32),
                ("descriptorCount", U32),
                ("descriptorType", U32),
                ("pImageInfo", PTR),
                ("pBufferInfo", PTR),
                ("pTexelBufferView", PTR)]


class CommandPoolCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32),
                ("queueFamilyIndex", U32)]


class CommandBufferAllocateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("commandPool", U64),
                ("level", U32),
                ("commandBufferCount", U32)]


class CommandBufferBeginInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32),
                ("pInheritanceInfo", PTR)]


class FenceCreateInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("flags", U32)]


class MemoryBarrier(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("srcAccessMask", U32),
                ("dstAccessMask", U32)]


class SubmitInfo(ctypes.Structure):
    _fields_ = [("sType", U32), ("pNext", PTR),
                ("waitSemaphoreCount", U32),
                ("pWaitSemaphores", PTR),
                ("pWaitDstStageMask", PTR),
                ("commandBufferCount", U32),
                ("pCommandBuffers", PTR),
                ("signalSemaphoreCount", U32),
                ("pSignalSemaphores", PTR)]


def carga_vulkan():
    candidatos = []
    hallada = ctypes.util.find_library("vulkan")
    if hallada:
        candidatos.append(hallada)
    candidatos += ["libvulkan.so.1", "libvulkan.so",
                   "vulkan-1.dll"]
    for nombre in candidatos:
        try:
            return ctypes.CDLL(nombre), nombre
        except OSError:
            continue
    raise FallaGpu("sin libvulkan del sistema "
                   "(driver Vulkan no instalado)")


class Vulkan:
    def __init__(self):
        self.lib, self.nombre_lib = carga_vulkan()
        self.instancia = None
        self.dispositivo = None
        self.cola = None
        self.fisico = None
        self.props = None
        self.familia = None
        self._limpieza = []

    def fn(self, nombre):
        f = getattr(self.lib, nombre, None)
        if f is None:
            raise FallaGpu(f"libvulkan sin {nombre}")
        f.restype = ctypes.c_int32
        return f

    def exige(self, resultado, que):
        if resultado != 0:
            raise FallaGpu(
                f"{que} fallo VkResult={resultado}")

    def abre(self, indice_pedido):
        # API 1.3 -> 1.1: SPIR-V 1.3 pide Vulkan 1.1+.
        ultimo = None
        for api in (0x00403000, 0x00402000,
                    0x00401000):
            app = AppInfo(0, None, b"void-gpu", 1,
                          b"void", 1, api)
            info = InstanceCreateInfo(
                1, None, 0, ctypes.addressof(app),
                0, None, 0, None)
            instancia = PTR()
            r = self.fn("vkCreateInstance")(
                ctypes.byref(info), None,
                ctypes.byref(instancia))
            if r == 0 and instancia.value:
                self.instancia = instancia
                break
            ultimo = r
        if not self.instancia:
            raise FallaGpu(
                "vkCreateInstance fallo "
                f"VkResult={ultimo} (sin ICD/driver "
                "Vulkan utilizable)")
        cuenta = U32(0)
        self.exige(self.fn(
            "vkEnumeratePhysicalDevices")(
                self.instancia, ctypes.byref(cuenta),
                None), "vkEnumeratePhysicalDevices")
        if cuenta.value == 0:
            raise FallaGpu(
                "Vulkan sin dispositivos fisicos")
        fisicos = (PTR * cuenta.value)()
        self.exige(self.fn(
            "vkEnumeratePhysicalDevices")(
                self.instancia, ctypes.byref(cuenta),
                fisicos), "vkEnumeratePhysicalDevices")
        candidatos = []
        for i in range(cuenta.value):
            props = DeviceProps()
            self.lib.vkGetPhysicalDeviceProperties(
                fisicos[i], ctypes.byref(props))
            nombre = props.deviceName.decode(
                "utf-8", "replace").strip("\x00 ")
            es_software = (
                props.deviceType == 4 or any(
                    s in nombre.lower()
                    for s in SOFTWARE))
            candidatos.append({
                "indice": i, "fisico": fisicos[i],
                "props": props, "nombre": nombre,
                "software": es_software})
        self.todos = [{
            "indice": c["indice"],
            "nombre": c["nombre"],
            "tipo": c["props"].deviceType,
            "vendor_id": hex(c["props"].vendorID),
            "device_id": hex(c["props"].deviceID),
            "software": c["software"],
        } for c in candidatos]
        if indice_pedido is not None:
            if not 0 <= indice_pedido < len(candidatos):
                raise FallaGpu(
                    "indice de dispositivo fuera de "
                    f"rango: {indice_pedido}")
            elegidos = [candidatos[indice_pedido]]
        else:
            orden = {2: 0, 1: 1, 3: 2, 0: 3, 4: 4}
            elegidos = sorted(
                candidatos,
                key=lambda c: orden.get(
                    c["props"].deviceType, 5))
        elegido = None
        for c in elegidos:
            if not c["software"]:
                elegido = c
                break
        if elegido is None:
            nombres = ", ".join(
                c["nombre"] or "sin nombre"
                for c in candidatos)
            raise FallaGpu(
                "solo hay dispositivo CPU/software "
                f"({nombres}); no es GPU real")
        props = elegido["props"]
        api = props.apiVersion
        if (api >> 22, (api >> 12) & 0x3FF) < (1, 1):
            raise FallaGpu(
                "dispositivo Vulkan < 1.1; los "
                "kernels son SPIR-V 1.3")
        self.fisico = elegido["fisico"]
        self.props = props
        self.nombre = elegido["nombre"]
        self.indice = elegido["indice"]
        # Familia de colas con compute (bit 0x2).
        cuenta_f = U32(0)
        self.lib.vkGetPhysicalDeviceQueueFamilyProperties(
            self.fisico, ctypes.byref(cuenta_f), None)
        familias = (QueueFamilyProps
                    * cuenta_f.value)()
        self.lib.vkGetPhysicalDeviceQueueFamilyProperties(
            self.fisico, ctypes.byref(cuenta_f),
            familias)
        for i, fam in enumerate(familias):
            if fam.queueFlags & 0x2 and fam.queueCount:
                self.familia = i
                break
        if self.familia is None:
            raise FallaGpu(
                "dispositivo sin cola compute")
        prioridad = ctypes.c_float(1.0)
        cola_info = DeviceQueueCreateInfo(
            2, None, 0, self.familia, 1,
            ctypes.addressof(prioridad))
        dev_info = DeviceCreateInfo(
            3, None, 0, 1,
            ctypes.addressof(cola_info),
            0, None, 0, None, None)
        dispositivo = PTR()
        self.exige(self.fn("vkCreateDevice")(
            self.fisico, ctypes.byref(dev_info),
            None, ctypes.byref(dispositivo)),
            "vkCreateDevice")
        self.dispositivo = dispositivo
        cola = PTR()
        self.lib.vkGetDeviceQueue(
            self.dispositivo, self.familia, 0,
            ctypes.byref(cola))
        if not cola.value:
            raise FallaGpu("vkGetDeviceQueue sin cola")
        self.cola = cola

    def memoria_visible(self, requisitos):
        props = MemoryProps()
        self.lib.vkGetPhysicalDeviceMemoryProperties(
            self.fisico, ctypes.byref(props))
        # HOST_VISIBLE 0x2 | HOST_COHERENT 0x4.
        for i in range(props.memoryTypeCount):
            if (requisitos.memoryTypeBits >> i) & 1 \
                    and props.memoryTypes[i] \
                    .propertyFlags & 0x6 == 0x6:
                return i
        raise FallaGpu(
            "sin memoria host-visible/coherente")

    def buffer(self, datos):
        info = BufferCreateInfo(
            12, None, 0, len(datos), 0x20, 0, 0, None)
        buf = U64(0)
        self.exige(self.fn("vkCreateBuffer")(
            self.dispositivo, ctypes.byref(info),
            None, ctypes.byref(buf)), "vkCreateBuffer")
        req = MemoryRequirements()
        self.lib.vkGetBufferMemoryRequirements(
            self.dispositivo, buf, ctypes.byref(req))
        alloc = MemoryAllocateInfo(
            5, None, req.size,
            self.memoria_visible(req))
        memoria = U64(0)
        self.exige(self.fn("vkAllocateMemory")(
            self.dispositivo, ctypes.byref(alloc),
            None, ctypes.byref(memoria)),
            "vkAllocateMemory")
        self.exige(self.fn("vkBindBufferMemory")(
            self.dispositivo, buf, memoria, 0),
            "vkBindBufferMemory")
        puntero = PTR()
        self.exige(self.fn("vkMapMemory")(
            self.dispositivo, memoria, 0, len(datos),
            0, ctypes.byref(puntero)), "vkMapMemory")
        ctypes.memmove(puntero.value, datos,
                       len(datos))
        self._limpieza.append(
            ("buffer", buf.value, memoria.value,
             puntero.value))
        return buf.value, puntero.value

    def corre_kernel(self, raiz, caso,
                     repeticiones):
        spv = open(os.path.join(raiz, caso["spv"]),
                   "rb").read()
        if len(spv) % 4 or spv[:4] != b"\x03\x02\x23\x07":
            raise FallaGpu(
                f"{caso['spv']} no es SPIR-V")
        buf_x, _ = self.buffer(caso["x"])
        buf_y, _ = self.buffer(caso["y"])
        centinela = b"\xa5" * len(caso["esperado"])
        buf_c, ptr_c = self.buffer(centinela)
        modulo_info = ShaderModuleCreateInfo(
            16, None, 0, len(spv),
            ctypes.c_char_p(spv))
        modulo = U64(0)
        self.exige(self.fn("vkCreateShaderModule")(
            self.dispositivo,
            ctypes.byref(modulo_info), None,
            ctypes.byref(modulo)),
            "vkCreateShaderModule")
        bindings = (DescSetLayoutBinding * 3)(
            *[DescSetLayoutBinding(i, 7, 1, 0x20, None)
              for i in range(3)])
        dsl_info = DescSetLayoutCreateInfo(
            32, None, 0, 3,
            ctypes.addressof(bindings))
        dsl = U64(0)
        self.exige(self.fn(
            "vkCreateDescriptorSetLayout")(
                self.dispositivo,
                ctypes.byref(dsl_info), None,
                ctypes.byref(dsl)),
                "vkCreateDescriptorSetLayout")
        dsl_arr = (U64 * 1)(dsl.value)
        layout_info = PipelineLayoutCreateInfo(
            30, None, 0, 1,
            ctypes.addressof(dsl_arr), 0, None)
        layout = U64(0)
        self.exige(self.fn("vkCreatePipelineLayout")(
            self.dispositivo,
            ctypes.byref(layout_info), None,
            ctypes.byref(layout)),
            "vkCreatePipelineLayout")
        etapa = ShaderStageCreateInfo(
            18, None, 0, 0x20, modulo.value,
            b"main", None)
        pipe_info = ComputePipelineCreateInfo(
            29, None, 0, etapa, layout.value, 0, -1)
        pipeline = U64(0)
        self.exige(self.fn("vkCreateComputePipelines")(
            self.dispositivo, U64(0), 1,
            ctypes.byref(pipe_info), None,
            ctypes.byref(pipeline)),
            "vkCreateComputePipelines")
        tam_pool = (DescPoolSize * 1)(
            DescPoolSize(7, 3))
        pool_info = DescPoolCreateInfo(
            33, None, 0, 1, 1,
            ctypes.addressof(tam_pool))
        pool = U64(0)
        self.exige(self.fn("vkCreateDescriptorPool")(
            self.dispositivo, ctypes.byref(pool_info),
            None, ctypes.byref(pool)),
            "vkCreateDescriptorPool")
        alloc_info = DescSetAllocateInfo(
            34, None, pool.value, 1,
            ctypes.addressof(dsl_arr))
        conjunto = U64(0)
        self.exige(self.fn("vkAllocateDescriptorSets")(
            self.dispositivo,
            ctypes.byref(alloc_info),
            ctypes.byref(conjunto)),
            "vkAllocateDescriptorSets")
        infos_buf = (DescBufferInfo * 3)(
            DescBufferInfo(buf_x, 0, len(caso["x"])),
            DescBufferInfo(buf_y, 0, len(caso["y"])),
            DescBufferInfo(buf_c, 0,
                           len(caso["esperado"])))
        escrituras = (WriteDescSet * 3)(*[
            WriteDescSet(
                35, None, conjunto.value, i, 0, 1, 7,
                None,
                ctypes.addressof(infos_buf) + i
                * ctypes.sizeof(DescBufferInfo),
                None)
            for i in range(3)])
        self.lib.vkUpdateDescriptorSets(
            self.dispositivo, 3, escrituras, 0, None)
        pool_cmd_info = CommandPoolCreateInfo(
            39, None, 0x2, self.familia)
        pool_cmd = U64(0)
        self.exige(self.fn("vkCreateCommandPool")(
            self.dispositivo,
            ctypes.byref(pool_cmd_info), None,
            ctypes.byref(pool_cmd)),
            "vkCreateCommandPool")
        cmd_info = CommandBufferAllocateInfo(
            40, None, pool_cmd.value, 0, 1)
        cmd = PTR()
        self.exige(self.fn("vkAllocateCommandBuffers")(
            self.dispositivo, ctypes.byref(cmd_info),
            ctypes.byref(cmd)),
            "vkAllocateCommandBuffers")
        fence_info = FenceCreateInfo(7, None, 0)
        fence = U64(0)
        self.exige(self.fn("vkCreateFence")(
            self.dispositivo, ctypes.byref(fence_info),
            None, ctypes.byref(fence)),
            "vkCreateFence")
        for tipo, valor in (
                ("fence", fence.value),
                ("pool_cmd", pool_cmd.value),
                ("pool", pool.value),
                ("pipeline", pipeline.value),
                ("layout", layout.value),
                ("dsl", dsl.value),
                ("modulo", modulo.value)):
            self._limpieza.append((tipo, valor))

        tiempos = []
        leido = None
        for vuelta in range(repeticiones + 1):
            ctypes.memmove(ptr_c, centinela,
                           len(centinela))
            self.exige(self.fn("vkResetCommandBuffer")(
                cmd, 0), "vkResetCommandBuffer")
            begin = CommandBufferBeginInfo(
                42, None, 0, None)
            self.exige(self.fn("vkBeginCommandBuffer")(
                cmd, ctypes.byref(begin)),
                "vkBeginCommandBuffer")
            self.lib.vkCmdBindPipeline(cmd, 1,
                                       U64(pipeline.value))
            conjunto_arr = (U64 * 1)(conjunto.value)
            self.lib.vkCmdBindDescriptorSets(
                cmd, 1, U64(layout.value), 0, 1,
                conjunto_arr, 0, None)
            gx, gy, gz = caso["grid"]
            self.lib.vkCmdDispatch(cmd, gx, gy, gz)
            # Escritura del shader visible al host
            # antes de leer el buffer mapeado:
            # COMPUTE -> HOST, SHADER_WRITE ->
            # HOST_READ.
            barrera = MemoryBarrier(46, None, 0x40,
                                    0x2000)
            self.lib.vkCmdPipelineBarrier(
                cmd, 0x800, 0x4000, 0, 1,
                ctypes.byref(barrera), 0, None,
                0, None)
            self.exige(self.fn("vkEndCommandBuffer")(
                cmd), "vkEndCommandBuffer")
            cmd_arr = (PTR * 1)(cmd)
            submit = SubmitInfo(
                4, None, 0, None, None, 1,
                ctypes.addressof(cmd_arr), 0, None)
            t0 = time.perf_counter()
            self.exige(self.fn("vkQueueSubmit")(
                self.cola, 1, ctypes.byref(submit),
                U64(fence.value)), "vkQueueSubmit")
            r = self.fn("vkWaitForFences")(
                self.dispositivo, 1,
                (U64 * 1)(fence.value), 1,
                U64(10_000_000_000))
            ms = (time.perf_counter() - t0) * 1000
            self.exige(r, "vkWaitForFences")
            fence_arr = (U64 * 1)(fence.value)
            self.exige(self.fn("vkResetFences")(
                self.dispositivo, 1, fence_arr),
                "vkResetFences")
            leido = ctypes.string_at(
                ptr_c, len(caso["esperado"]))
            if leido != caso["esperado"]:
                raise FallaGpu(
                    f"{caso['nombre']}: resultado GPU "
                    "no calza exacto contra esperado")
            if vuelta:
                tiempos.append(ms)
        return {
            "nombre": caso["nombre"],
            "spv": caso["spv"],
            "sha256": sha256_de(
                os.path.join(raiz, caso["spv"])),
            "bytes": len(spv),
            "grid": list(caso["grid"]),
            "bloque": caso["bloque"],
            "exacto": True,
            "repeticiones": repeticiones,
            "ms_mediana": round(
                statistics.median(tiempos), 3),
            "resultado_sha256": hashlib.sha256(
                leido).hexdigest(),
        }

    def cierra(self):
        destructores = {
            "fence": "vkDestroyFence",
            "pool_cmd": "vkDestroyCommandPool",
            "pool": "vkDestroyDescriptorPool",
            "pipeline": "vkDestroyPipeline",
            "layout": "vkDestroyPipelineLayout",
            "dsl": "vkDestroyDescriptorSetLayout",
            "modulo": "vkDestroyShaderModule",
        }
        if self.dispositivo:
            try:
                self.lib.vkDeviceWaitIdle(
                    self.dispositivo)
            except Exception:
                pass
            for item in reversed(self._limpieza):
                try:
                    if item[0] == "buffer":
                        self.lib.vkUnmapMemory(
                            self.dispositivo,
                            U64(item[2]))
                        self.lib.vkDestroyBuffer(
                            self.dispositivo,
                            U64(item[1]), None)
                        self.lib.vkFreeMemory(
                            self.dispositivo,
                            U64(item[2]), None)
                    else:
                        getattr(self.lib,
                                destructores[item[0]])(
                            self.dispositivo,
                            U64(item[1]), None)
                except Exception:
                    pass
            self.lib.vkDestroyDevice(
                self.dispositivo, None)
            self.dispositivo = None
        if self.instancia:
            self.lib.vkDestroyInstance(
                self.instancia, None)
            self.instancia = None


def main():
    raiz = os.path.dirname(os.path.abspath(__file__))
    salida = None
    simulado = False
    indice = None
    repeticiones = 5
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--raiz" and i + 1 < len(args):
            raiz = os.path.abspath(args[i + 1])
            i += 2
        elif args[i] == "--salida" and i + 1 < len(args):
            salida = os.path.abspath(args[i + 1])
            i += 2
        elif args[i] == "--simulado":
            simulado = True
            i += 1
        elif args[i] == "--dispositivo" \
                and i + 1 < len(args):
            indice = int(args[i + 1])
            i += 2
        elif args[i] == "--repeticiones" \
                and i + 1 < len(args):
            repeticiones = int(args[i + 1])
            i += 2
        else:
            print(json.dumps(
                {"ok": False, "gpu_real": False,
                 "error": "uso: corre-gpu.py "
                          "[--raiz DIR] [--salida JSON] "
                          "[--simulado] "
                          "[--dispositivo N] "
                          "[--repeticiones N]"}))
            return 2
    if not 1 <= repeticiones <= 50:
        print(json.dumps({"ok": False,
                          "gpu_real": False,
                          "error": "repeticiones 1..50"}))
        return 2
    if salida is None:
        salida = os.path.join(raiz, "recibo-gpu.json")

    # Hashes primero: sin calzar no se carga
    # Vulkan ni se despacha nada.
    try:
        manifiesto = json.load(open(
            os.path.join(raiz, "MANIFIESTO-GPU.json"),
            encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(json.dumps(
            {"ok": False, "gpu_real": False,
             "error": f"manifiesto ilegible: {e}"},
            ensure_ascii=False))
        return 9
    if manifiesto.get("version") != VERSION:
        print(json.dumps(
            {"ok": False, "gpu_real": False,
             "error": "manifiesto no es v146"}))
        return 9
    hashes = {}
    for e in manifiesto["archivos"]:
        ruta = os.path.join(raiz, e["ruta"])
        if not os.path.isfile(ruta) \
                or os.path.getsize(ruta) != e["bytes"] \
                or sha256_de(ruta) != e["sha256"]:
            print(json.dumps(
                {"ok": False, "gpu_real": False,
                 "error": "hash no calza: "
                          + e["ruta"]},
                ensure_ascii=False))
            return 9
        hashes[e["ruta"]] = e["sha256"]

    casos = [fabrica() for fabrica in CASOS]
    ptx = [{
        "nombre": c["nombre"], "ptx": c["ptx"],
        "sha256": hashes[c["ptx"]],
        "ejecutado": False,
        "nota": "gemelo PTX sm_80 en el paquete; "
                "este corredor Vulkan no lo corre",
    } for c in casos]
    base = {
        "version": VERSION,
        "maquina": platform.machine(),
        "sistema": platform.system(),
        "hashes_manifiesto": hashes,
        "ptx": ptx,
    }

    if simulado:
        resultados = []
        for caso in casos:
            t0 = time.perf_counter()
            leido = caso["simula"]()
            ms = (time.perf_counter() - t0) * 1000
            if leido != caso["esperado"]:
                print(json.dumps(
                    {"ok": False, "gpu_real": False,
                     "modo": "simulado",
                     "error": caso["nombre"]
                              + ": simulado no calza"},
                    ensure_ascii=False))
                return 9
            resultados.append({
                "nombre": caso["nombre"],
                "spv": caso["spv"],
                "sha256": hashes[caso["spv"]],
                "grid": list(caso["grid"]),
                "bloque": caso["bloque"],
                "exacto": True,
                "ms_cpu": round(ms, 3),
                "resultado_sha256":
                    hashlib.sha256(leido).hexdigest(),
            })
        recibo = dict(base, ok=True, gpu_real=False,
                      modo="simulado",
                      dispositivo=None,
                      vulkaninfo=info_vulkaninfo(),
                      kernels=resultados,
                      nota="simulado en CPU declarado; "
                           "no cierra C12")
        with open(salida, "w", encoding="utf-8") as f:
            json.dump(recibo, f, ensure_ascii=False,
                      indent=2)
            f.write("\n")
        print(json.dumps(recibo, ensure_ascii=False))
        return 0

    vk = None
    try:
        vk = Vulkan()
        vk.abre(indice)
        resultados = [vk.corre_kernel(
            raiz, caso, repeticiones)
            for caso in casos]
        props = vk.props
        api = props.apiVersion
        dispositivo = {
            "indice": vk.indice,
            "nombre": vk.nombre,
            "tipo": props.deviceType,
            "vendor_id": hex(props.vendorID),
            "device_id": hex(props.deviceID),
            "driver_version_cruda":
                props.driverVersion,
            "api_version": f"{api >> 22}."
                           f"{(api >> 12) & 0x3FF}."
                           f"{api & 0xFFF}",
            "cola_compute_familia": vk.familia,
            "libvulkan": vk.nombre_lib,
            "todos": vk.todos,
        }
    except FallaGpu as e:
        print(json.dumps(
            dict(base, ok=False, gpu_real=False,
                 modo="vulkan_real",
                 vulkaninfo=info_vulkaninfo(),
                 error=str(e)),
            ensure_ascii=False))
        return 9
    finally:
        if vk is not None:
            vk.cierra()
    recibo = dict(
        base, ok=True, gpu_real=True,
        modo="vulkan_real", dispositivo=dispositivo,
        vulkaninfo=info_vulkaninfo(),
        kernels=resultados,
        nota="dispatch Vulkan real con resultados "
             "exactos; este recibo con hashes que "
             "calzan el manifiesto cierra C12")
    with open(salida, "w", encoding="utf-8") as f:
        json.dump(recibo, f, ensure_ascii=False,
                  indent=2)
        f.write("\n")
    print(json.dumps(recibo, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
