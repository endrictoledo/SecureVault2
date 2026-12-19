package securevault.proxy2;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Escudo 1 del Proxy: Rate Limiting por dirección IP.
 * Evita que un atacante sature el servidor o haga fuerza bruta enviando
 * cientos de peticiones por segundo desde la misma computadora.
 */
/**
 *
 * @author endri
 */
public final class LimitadorTasaIP {

    // Si alguna vez se acumulan más de 1024 IPs distintas, limpiamos las viejas para no gastar RAM
    private static final int LIMITE_LIMPIEZA = 1024;

    // Máximo de peticiones permitidas por IP dentro de cada ventana de tiempo (ej. 20 peticiones)
    private final int maxPeticiones;
    // Duración de la ventana de tiempo en milisegundos (ej. 10,000 ms = 10 segundos)
    private final long ventanaMs;

    // Tabla "IP -> Contador". Usamos ConcurrentHashMap (en vez de HashMap normal) porque
    // 20 hilos del Proxy pueden consultar y actualizar esta tabla AL MISMO TIEMPO sin corromperla.
    private final ConcurrentHashMap<String, ContadorVentana> contadores = new ConcurrentHashMap<>();

    public LimitadorTasaIP(int maxPeticiones, long ventanaMs) {
        if (maxPeticiones < 1 || ventanaMs < 1L) {
            throw new IllegalArgumentException("El límite de peticiones y la ventana deben ser mayores a 0.");
        }
        this.maxPeticiones = maxPeticiones;
        this.ventanaMs = ventanaMs;
    }

    /**
     * Pregunta si esta IP todavía tiene permiso para hacer una petición.
     * Devuelve true si pasa, o false si ya se pasó del límite (se debe bloquear con 429).
     */
    public boolean permitir(String ipCliente) {
        String claveIp = (ipCliente == null || ipCliente.trim().isEmpty()) ? "desconocida" : ipCliente;
        long ahora = System.currentTimeMillis();

        // Limpieza preventiva por si muchas IPs atacantes llenan el mapa en memoria
        if (contadores.size() > LIMITE_LIMPIEZA) {
            limpiarExpirados(ahora);
        }

        // Busca el contador de esta IP; si es la primera vez que entra, le crea uno nuevo
        ContadorVentana contador = contadores.computeIfAbsent(claveIp, k -> new ContadorVentana(ahora));

        // Suma 1 petición y revisa si sigue dentro del máximo permitido
        return contador.incrementarYRevisar(ahora, ventanaMs, maxPeticiones);
    }

    // Borra del mapa las IPs que ya llevan tiempo sin conectarse para liberar memoria RAM
    private void limpiarExpirados(long ahora) {
        Iterator<Map.Entry<String, ContadorVentana>> it = contadores.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().estaExpirado(ahora, ventanaMs)) {
                it.remove();
            }
        }
    }

    /**
     * Lleva la cuenta de UNA sola IP: en qué momento empezó su reloj de 10 segundos
     * y cuántas peticiones lleva hechas dentro de esos 10 segundos.
     */
    private static final class ContadorVentana {

        private long inicioVentanaMs;
        private int conteo;

        ContadorVentana(long ahora) {
            this.inicioVentanaMs = ahora;
            this.conteo = 0;
        }

        // 'synchronized' hace fila si 2 peticiones de la MISMA IP llegan en el mismo milisegundo,
        // evitando que el conteo se pierda o se sume mal.
        synchronized boolean incrementarYRevisar(long ahora, long ventanaMs, int maxPeticiones) {
            // Si ya pasaron más de 10 segundos desde que empezó la ventana, reiniciamos el reloj y la cuenta a 0
            if (ahora - inicioVentanaMs >= ventanaMs) {
                inicioVentanaMs = ahora;
                conteo = 0;
            }
            conteo++;
            // Si lleva 20 o menos -> true (pasa). Si ya es la #21 -> false (BLOQUEADO)
            return conteo <= maxPeticiones;
        }

        synchronized boolean estaExpirado(long ahora, long ventanaMs) {
            return (ahora - inicioVentanaMs) >= (ventanaMs * 2L);
        }
    }
}