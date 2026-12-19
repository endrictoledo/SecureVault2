package securevault.server2.seguridad;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Control en memoria de intentos fallidos de inicio de sesión y bloqueo temporal anti-fuerza bruta.
 */
public final class ControlIntentosLogin {

    public static final int MAX_INTENTOS_FALLIDOS = 5;
    public static final long DURACION_BLOQUEO_MS = 5 * 60 * 1000L;

    private final int maxIntentos;
    private final long duracionBloqueoMs;
    private final ConcurrentHashMap<Integer, EstadoIntentos> estadoPorUsuario = new ConcurrentHashMap<>();

    public ControlIntentosLogin() {
        this(MAX_INTENTOS_FALLIDOS, DURACION_BLOQUEO_MS);
    }

    public ControlIntentosLogin(int maxIntentos, long duracionBloqueoMs) {
        if (maxIntentos < 1 || duracionBloqueoMs < 1_000L) {
            throw new IllegalArgumentException("Parámetros inválidos para ControlIntentosLogin.");
        }
        this.maxIntentos = maxIntentos;
        this.duracionBloqueoMs = duracionBloqueoMs;
    }

    public boolean estaBloqueado(int idUsuario) {
        EstadoIntentos estado = estadoPorUsuario.get(idUsuario);
        if (estado == null) {
            return false;
        }
        synchronized (estado) {
            if (estado.bloqueadoHastaMs > 0L) {
                if (System.currentTimeMillis() < estado.bloqueadoHastaMs) {
                    return true;
                }
                estado.bloqueadoHastaMs = 0L;
                estado.fallos = 0;
            }
            return false;
        }
    }

    public void registrarFallo(int idUsuario) {
        EstadoIntentos estado = estadoPorUsuario.computeIfAbsent(idUsuario, k -> new EstadoIntentos());
        synchronized (estado) {
            estado.fallos++;
            if (estado.fallos >= maxIntentos) {
                estado.bloqueadoHastaMs = System.currentTimeMillis() + duracionBloqueoMs;
                estado.fallos = 0;
            }
        }
    }

    public void reiniciar(int idUsuario) {
        estadoPorUsuario.remove(idUsuario);
    }

    private static final class EstadoIntentos {
        private int fallos;
        private long bloqueadoHastaMs;
    }
}
