/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para nombres de usuario (ej. "operador1"). Usa
 * una LISTA BLANCA (allowlist): solo acepta letras, números, punto, guion bajo
 * o guion. Cualquier comilla, espacio o símbolo SQL (como "' OR 1=1 --") queda
 * bloqueado al instante.
 */
/**
 *
 * @author endri
 */
public final class NombreUsuario {

    // Explicación del patrón (regex):
    // ^  = debe empezar así desde el primer carácter
    // [a-zA-Z0-9._-] = SOLO se permiten letras sin acento, números, '.', '_' o '-'
    // {3,50} = debe medir mínimo 3 y máximo 50 caracteres
    // $  = debe terminar así (no se permiten caracteres extra escondidos al final)
    private static final String REGEX = "^[a-zA-Z0-9._-]{3,50}$";

    // Compilamos el patrón una sola vez en memoria (es mucho más rápido que compilarlo en cada login)
    private static final Pattern PATRON = Pattern.compile(REGEX);

    // Campo 'final': una vez validado y guardado aquí, JAMÁS se puede modificar (inmutable)
    private final String valor;

    // Constructor privado: nadie puede hacer "new NombreUsuario(...)" sin pasar por of(...)
    private NombreUsuario(String valor) {
        // Si es nulo o no cumple la lista blanca exactamente de principio a fin -> rechazo inmediato
        if (valor == null || !PATRON.matcher(valor).matches()) {
            throw new ValidacionDominioException(
                    "Nombre de usuario inválido (debe medir 3-50 caracteres: letras, números, '.', '_' o '-').");
        }
        this.valor = valor;
    }

    // Puerta de entrada única: quita espacios accidentales al inicio/final (trim) y valida
    public static NombreUsuario of(String textoCrudo) {
        return new NombreUsuario(textoCrudo == null ? null : textoCrudo.trim());
    }

    // Solo tiene lectura (getter), NUNCA setter -> garantiza inmutabilidad
    public String getValor() {
        return valor;
    }

    // equals y hashCode permiten comparar dos objetos NombreUsuario por su texto interno
    @Override
    public boolean equals(Object o) {
        return (o instanceof NombreUsuario) && valor.equals(((NombreUsuario) o).valor);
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
