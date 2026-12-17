/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.seguridad;

import java.util.Arrays;

/**
 *
 * @author endri
 */
public class TestSecretoSeguro {

    public static void main(String[] args) {
        System.out.println("=== Prueba Read-Once Objects (SecretoSeguro) ===");

        // 1) Probar consumo único con char[] (ej. PIN MFA del teclado virtual)
        char[] pinOriginal = {'4', '8', '2', '9', '1', '0'};
        try (SecretoSeguro secreto = new SecretoSeguro(pinOriginal)) {
            // Limpiamos el arreglo original de inmediato
            SecretoSeguro.limpiarArreglo(pinOriginal);

            char[] leido = secreto.consumirChars();
            if (!"482910".equals(new String(leido))) {
                throw new AssertionError("No devolvió el PIN esperado.");
            }
            System.out.println("[OK] 1ra lectura correcta; arreglo interno borrado.");

            // Limpiamos también la copia recibida
            SecretoSeguro.limpiarArreglo(leido);
            for (char c : leido) {
                if (c != '\0') {
                    throw new AssertionError("La copia no se limpió con ceros.");
                }
            }
            System.out.println("[OK] Copia sobrescrita con '\\0' correctamente.");

            // 2) Intentar leer una SEGUNDA vez -> DEBE lanzar IllegalStateException
            try {
                secreto.consumirChars();
                throw new AssertionError("Debió lanzar IllegalStateException en la 2da lectura.");
            } catch (IllegalStateException esperado) {
                System.out.println("[OK] 2da lectura bloqueada: " + esperado.getMessage());
            }
        }

        // 3) Probar con byte[] (ej. clave privada)
        byte[] llave = {10, 20, 30, 40};
        try (SecretoSeguro secretoBytes = new SecretoSeguro(llave)) {
            byte[] copia = secretoBytes.consumirBytes();
            if (!Arrays.equals(llave, copia)) {
                throw new AssertionError("No devolvió los bytes esperados.");
            }
            SecretoSeguro.limpiarArreglo(copia);
            System.out.println("[OK] SecretoSeguro con byte[] verificado.");
        }

        System.out.println("=== [EXITO] SecretoSeguro pasó todas las pruebas ===");
    }
}
