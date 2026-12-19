/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Objects;

/**
 * Primitiva de Dominio inmutable para montos de órdenes financieras críticas.
 * Impide montos negativos, ceros, montos absurdos gigantes o más de 2
 * decimales.
 */
/**
 *
 * @author endri
 */
public final class MontoOrden {

    // Límites de negocio seguros: mínimo 1 centavo, máximo 10 millones
    private static final BigDecimal MONTO_MINIMO = new BigDecimal("0.01");
    private static final BigDecimal MONTO_MAXIMO = new BigDecimal("10000000.00");
    private static final int MAX_DECIMALES = 2;

    // BigDecimal es inmutable y exacto para dinero (a diferencia de double o float)
    private final BigDecimal valor;

    private MontoOrden(BigDecimal valor) {
        // Explicación de las 4 revisiones:
        // 1) valor == null -> no puede faltar
        // 2) valor.scale() > 2 -> rechaza cosas como "150.999" (más de 2 decimales)
        // 3) compareTo(MONTO_MINIMO) < 0 -> rechaza 0 o negativos (ej. "-500.00")
        // 4) compareTo(MONTO_MAXIMO) > 0 -> rechaza cantidades fuera de rango
        if (valor == null
                || valor.scale() > MAX_DECIMALES
                || valor.compareTo(MONTO_MINIMO) < 0
                || valor.compareTo(MONTO_MAXIMO) > 0) {
            throw new ValidacionDominioException(
                    "Monto inválido: debe estar entre 0.01 y 10000000.00 con máximo 2 decimales.");
        }
        // Normalizamos para que "150" siempre quede guardado exactamente como "150.00".
        // RoundingMode.UNNECESSARY significa: "no redondees nunca; ya verificamos que tiene <= 2 decimales".
        this.valor = valor.setScale(MAX_DECIMALES, RoundingMode.UNNECESSARY);
    }

    public static MontoOrden of(String textoCrudo) {
        if (textoCrudo == null || textoCrudo.trim().isEmpty()) {
            throw new ValidacionDominioException("El monto de la orden es obligatorio.");
        }
        try {
            // Intenta convertir el texto a número exacto; si escribieron "abc" o "$100", cae al catch
            return new MontoOrden(new BigDecimal(textoCrudo.trim()));
        } catch (NumberFormatException ex) {
            throw new ValidacionDominioException("Formato numérico de monto inválido.");
        }
    }

    public BigDecimal getValor() {
        return valor;
    }

    /**
     * Devuelve el monto siempre con 2 decimales y sin notación científica (ej.
     * "15000.00"). Muy importante para que la Firma Digital RSA se calcule
     * siempre sobre el mismo texto exacto.
     */
    public String textoCanonico() {
        return valor.toPlainString();
    }

    @Override
    public boolean equals(Object o) {
        // En BigDecimal se compara con compareTo == 0 para comparar valor numérico exacto
        return (o instanceof MontoOrden) && valor.compareTo(((MontoOrden) o).valor) == 0;
    }

    @Override
    public int hashCode() {
        return Objects.hash(valor.stripTrailingZeros());
    }

    @Override
    public String toString() {
        return textoCanonico();
    }
}
