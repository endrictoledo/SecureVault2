/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

/**
 *
 * @author endri
 */
/**
 * Excepción propia que se lanza cuando cualquier dato de entrada rompe las
 * reglas de una Primitiva de Dominio (ej. monto negativo, caracteres raros,
 * texto muy largo). Hereda de IllegalArgumentException para no obligar a poner
 * try-catch por todos lados, y así el Core la atrapa en un solo lugar y
 * responde "400_BAD_REQUEST".
 */
public class ValidacionDominioException extends IllegalArgumentException {

    public ValidacionDominioException(String mensaje) {
        super(mensaje);
    }
}
