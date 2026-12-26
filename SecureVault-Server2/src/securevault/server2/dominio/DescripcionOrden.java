/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para la descripción de una orden financiera.
 * Bloquea caracteres invisibles de control (como saltos de línea que podrían romper
 * logs o tramas de una sola línea) y los símbolos '<' y '>' (prevención de inyección/XSS).
 */
/**
 *
 * @author endri
 */
public final class DescripcionOrden {

    private static final int LONGITUD_MIN = 5;
    private static final int LONGITUD_MAX = 500;

    // [\x00-\x1F\x7F] busca caracteres invisibles de control ASCII:
    // incluye '\0' (nulo), '\n' (salto de línea), '\r' (retorno) y '\t' (tabulador).
    // Si permitiéramos '\n', un atacante podría inyectar líneas falsas en los logs (Log Injection).
    private static final Pattern CARACTERES_CONTROL = Pattern.compile("[\\x00-\\x1F\\x7F]");

    private final String valor;

    private DescripcionOrden(String valor) {
        if (valor == null
                || valor.length() < LONGITUD_MIN
                || valor.length() > LONGITUD_MAX
                || CARACTERES_CONTROL.matcher(valor).find()
                || valor.contains("<")
                || valor.contains(">")
                || valor.contains("|")) {
            throw new ValidacionDominioException(
                    "Descripción inválida (debe medir 5-500 caracteres, sin saltos de línea, '<', '>' ni '|').");
        }
        this.valor = valor;
    }

    public static DescripcionOrden of(String textoCrudo) {
        return new DescripcionOrden(textoCrudo == null ? null : textoCrudo.trim());
    }

    public String getValor() {
        return valor;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof DescripcionOrden) && valor.equals(((DescripcionOrden) o).valor);
    }

    @Override
    public int hashCode() {
        return Objects.hash(valor);
    }

    @Override
    public String toString() {
        return valor;
    }
}