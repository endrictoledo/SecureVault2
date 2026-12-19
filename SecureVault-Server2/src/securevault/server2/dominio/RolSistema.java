/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Primitiva de Dominio inmutable para los 3 roles aislados del sistema (Pág. 1
 * del PDF). Impide que alguien intente inyectar un rol inexistente como "ADMIN"
 * o "SUPERUSER".
 */
/**
 *
 * @author endri
 */
public final class RolSistema {

    public static final String OPERADOR = "OPERADOR";
    public static final String AUTORIZADOR = "AUTORIZADOR";
    public static final String AUDITOR = "AUDITOR";

    // Conjunto inmutable con los ÚNICOS 3 roles permitidos en todo SecureVault2
    private static final Set<String> ROLES_PERMITIDOS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(OPERADOR, AUTORIZADOR, AUDITOR))
    );

    private final String valor;

    private RolSistema(String valor) {
        if (valor == null || !ROLES_PERMITIDOS.contains(valor)) {
            throw new ValidacionDominioException(
                    "Rol no permitido en el sistema (solo OPERADOR, AUTORIZADOR o AUDITOR).");
        }
        this.valor = valor;
    }

    // Convierte a mayúsculas antes de validar (ej. "operador" -> "OPERADOR")
    public static RolSistema of(String textoCrudo) {
        return new RolSistema(textoCrudo == null ? null : textoCrudo.trim().toUpperCase(Locale.ROOT));
    }

    public String getValor() {
        return valor;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof RolSistema) && valor.equals(((RolSistema) o).valor);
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
