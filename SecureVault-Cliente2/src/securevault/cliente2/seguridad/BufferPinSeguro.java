package securevault.cliente2.seguridad;

import java.util.Arrays;

/**
 * Buffer seguro en memoria ({@code char[]}) para capturar dígitos del teclado virtual sin usar {@code String}.
 */
public final class BufferPinSeguro {

    private final int minDigitos;
    private final int maxDigitos;
    private final char[] buffer;
    private int longitud;

    public BufferPinSeguro(int minDigitos, int maxDigitos) {
        if (minDigitos < 1 || maxDigitos < minDigitos) {
            throw new IllegalArgumentException("Rango de dígitos inválido.");
        }
        this.minDigitos = minDigitos;
        this.maxDigitos = maxDigitos;
        this.buffer = new char[maxDigitos];
        this.longitud = 0;
    }

    public synchronized boolean agregarDigito(char digito) {
        if (digito < '0' || digito > '9' || longitud >= maxDigitos) {
            return false;
        }
        buffer[longitud++] = digito;
        return true;
    }

    public synchronized boolean retroceder() {
        if (longitud <= 0) {
            return false;
        }
        buffer[--longitud] = '\0';
        return true;
    }

    public synchronized void limpiar() {
        Arrays.fill(buffer, '\0');
        longitud = 0;
    }

    public synchronized boolean estaListo() {
        return longitud >= minDigitos && longitud <= maxDigitos;
    }

    public synchronized int getLongitud() {
        return longitud;
    }

    public int getMinDigitos() {
        return minDigitos;
    }

    public int getMaxDigitos() {
        return maxDigitos;
    }

    public synchronized SecretoSeguro consumirComoSecretoSeguro() {
        if (!estaListo()) {
            throw new IllegalStateException(
                    "El PIN debe tener entre " + minDigitos + " y " + maxDigitos + " dígitos.");
        }
        char[] copia = Arrays.copyOf(buffer, longitud);
        limpiar();
        try {
            return new SecretoSeguro(copia);
        } finally {
            SecretoSeguro.limpiarArreglo(copia);
        }
    }
}
