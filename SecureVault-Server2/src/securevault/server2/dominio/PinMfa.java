/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para el código PIN/MFA ingresado en el teclado
 * virtual. Garantiza que SOLO existan PINs de exactamente 6 dígitos numéricos
 * (ej. "482910").
 */
/**
 *
 * @author endri
 */
public final class PinMfa {

    // ^[0-9]{6}$ = exactamente 6 números del 0 al 9, sin letras ni espacios
    private static final Pattern PATRON = Pattern.compile("^[0-9]{6}$");

    private final String valor;

    private PinMfa(String valor) {
        if (valor == null || !PATRON.matcher(valor).matches()) {
            throw new ValidacionDominioException(
                    "PIN MFA inválido: debe contener exactamente 6 dígitos numéricos.");
        }
        this.valor = valor;
    }

    public static PinMfa of(String textoCrudo) {
        return new PinMfa(textoCrudo == null ? null : textoCrudo.trim());
    }

    /**
     * Valida que el arreglo contenga exactamente 6 dígitos ASCII sin crear un {@code String}
     * temporal (útil para flujos Read-Once desde {@code char[]}).
     */
    public static char[] validarComoChars(char[] pinCrudo) {
        if (pinCrudo == null || pinCrudo.length != 6) {
            throw new ValidacionDominioException(
                    "PIN MFA inválido: debe contener exactamente 6 dígitos numéricos.");
        }
        char[] copia = new char[6];
        for (int i = 0; i < 6; i++) {
            char c = pinCrudo[i];
            if (c < '0' || c > '9') {
                java.util.Arrays.fill(copia, '\0');
                throw new ValidacionDominioException(
                        "PIN MFA inválido: debe contener exactamente 6 dígitos numéricos.");
            }
            copia[i] = c;
        }
        return copia;
    }

    public String getValor() {
        return valor;
    }

    // Devuelve una copia en char[] para pasarlo a HashUtil.verificarPBKDF2 y limpiarlo después
    public char[] aChars() {
        return valor.toCharArray();
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof PinMfa) && valor.equals(((PinMfa) o).valor);
    }

    @Override
    public int hashCode() {
        return Objects.hash(valor);
    }
}
