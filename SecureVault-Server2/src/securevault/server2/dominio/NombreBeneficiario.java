/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para el nombre del beneficiario de una transferencia.
 * Permite nombres reales en español (con acentos y ñ) y nombres de empresas (ej. "Proveedor S.A."),
 * pero bloquea símbolos peligrosos como '<', '>', ';', '"', o saltos de línea.
 */

/**
 *
 * @author endri
 */
public final class NombreBeneficiario {

    // Explicación del patrón:
    // \p{L} = cualquier letra de cualquier idioma (incluye á, é, í, ó, ú, ñ, Ñ)
    // 0-9   = números
    // " .,'&-" = espacio, punto, coma, apóstrofe, ampersand (&) y guion (comunes en empresas)
    // {3,120} = entre 3 y 120 caracteres
    private static final String REGEX = "^[\\p{L}0-9 .,'&-]{3,120}$";
    private static final Pattern PATRON = Pattern.compile(REGEX);

    private final String valor;

    private NombreBeneficiario(String valor) {
        if (valor == null || !PATRON.matcher(valor).matches()) {
            throw new ValidacionDominioException(
                    "Nombre de beneficiario inválido (3 a 120 caracteres permitidos, sin símbolos peligrosos).");
        }
        this.valor = valor;
    }

    public static NombreBeneficiario of(String textoCrudo) {
        return new NombreBeneficiario(textoCrudo == null ? null : textoCrudo.trim());
    }

    public String getValor() {
        return valor;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof NombreBeneficiario) && valor.equals(((NombreBeneficiario) o).valor);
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