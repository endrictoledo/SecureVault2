/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Main.java to edit this template
 */
package securevault.proxy2;

/**
 *
 * @author endri
 */
public class SecureVaultProxy2 {

    /**
     * @param args the command line arguments
     */
    public static void main(String[] args) {
        String[] variables = {
            Constantes.ENV_ACCESS_KEY_ID,
            Constantes.ENV_PSK_SECRET,
            Constantes.ENV_DB_USER,
            Constantes.ENV_DB_PASS,
            Constantes.ENV_AES_STORAGE_KEY,
            Constantes.ENV_TOKEN_SECRET
        };

        System.out.println("=== Verificacion de Variables de Entorno ===");
        for (String nombre : variables) {
            String valor = System.getenv(nombre);
            if (valor != null && !valor.trim().isEmpty()) {
                System.out.println("[OK] " + nombre + " -> cargada (" + valor.length() + " caracteres)");
            } else {
                System.out.println("[ERROR] " + nombre + " -> NO encontrada (null)");
            }
        }
    }

}
