/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.red;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Escudo 2 del Proxy: lectura segura de una línea JSON por Socket con tope
 * máximo de bytes. Evita ataques DoS de memoria (OutOfMemoryError) causados por
 * tramas gigantes sin '\n'.
 */
/**
 *
 * @author endri
 */
public final class LectorTramaSeguro {

    private LectorTramaSeguro() {
    }

    /**
     * Excepción propia para distinguir cuando alguien intentó mandar una trama
     * más grande del límite permitido (5 MB) frente a un corte normal de red.
     */
    public static final class TramaExcedidaException extends IOException {

        public TramaExcedidaException(String mensaje) {
            super(mensaje);
        }
    }

    /**
     * Lee bytes del socket hasta encontrar '\n' (fin de trama) o hasta llegar a
     * maxBytes. Si el cliente manda más de maxBytes, lanza
     * TramaExcedidaException inmediatamente.
     */
    public static String leerLineaConLimite(InputStream flujoEntrada, int maxBytes) throws IOException {
        // BufferedInputStream usa un pequeño búfer interno (8 KB) para leer rápido sin sobrecargar CPU
        BufferedInputStream entrada = new BufferedInputStream(flujoEntrada);
        // Aquí vamos acumulando solo los bytes válidos de la línea
        ByteArrayOutputStream acumulador = new ByteArrayOutputStream();

        int byteLeido;
        int totalLeidos = 0;

        // Lee de a 1 byte; read() devuelve -1 cuando el otro lado cierra la conexión
        while ((byteLeido = entrada.read()) != -1) {
            // Si encontramos salto de línea '\n', terminó el mensaje JSON completo
            if (byteLeido == '\n') {
                break;
            }
            // Ignoramos '\r' (Windows a veces manda "\r\n" al final de las líneas)
            if (byteLeido == '\r') {
                continue;
            }

            totalLeidos++;
            // REGLA ANTI-DoS: Si se pasa de 5 MB, abortamos ANTES de seguir gastando RAM
            if (totalLeidos > maxBytes) {
                throw new TramaExcedidaException(
                        "La trama excede el límite máximo permitido de " + maxBytes + " bytes.");
            }
            acumulador.write(byteLeido);
        }

        // Si el cliente cerró la conexión sin mandar ni un solo byte, devolvemos null
        if (byteLeido == -1 && acumulador.size() == 0) {
            return null;
        }

        // Convertimos los bytes acumulados a texto UTF-8 limpio
        return new String(acumulador.toByteArray(), StandardCharsets.UTF_8);
    }
}
