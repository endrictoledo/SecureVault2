/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

/**
 *
 * @author endri
 */
public class TestToken {

    public static void main(String[] args) throws Exception {
        System.out.println("=== Prueba de Tokens [Header].[Payload].[Signature] ===");

        // 1) Token legítimo
        String token = TokenUtil.generarToken(1, "operador1", "OPERADOR");
        System.out.println("Token generado: " + token);

        DatosToken datos = TokenUtil.extraerDatosSiEsValido(token);
        if (datos == null || !"operador1".equals(datos.getUsername()) || !"OPERADOR".equals(datos.getRol())) {
            throw new AssertionError("El token válido debió aceptarse.");
        }
        System.out.println("[OK] Token válido verificado (jti=" + datos.getJti() + ", rol=" + datos.getRol() + ")");

        // 2) Alterar 1 sola letra del Payload (simula Prueba 3 del PDF del profesor)
        String[] partes = token.split("\\.");
        char c = partes[1].charAt(0) == 'a' ? 'b' : 'a';
        String tokenPayloadAlterado = partes[0] + "." + c + partes[1].substring(1) + "." + partes[2];
        if (TokenUtil.validarToken(tokenPayloadAlterado)) {
            throw new AssertionError("El token con payload alterado debió rechazarse.");
        }
        System.out.println("[OK] Token con 1 letra alterada en Payload -> RECHAZADO.");

        // 3) Alterar 1 sola letra de la Firma
        char f = partes[2].charAt(0) == 'A' ? 'B' : 'A';
        String tokenFirmaAlterada = partes[0] + "." + partes[1] + "." + f + partes[2].substring(1);
        if (TokenUtil.validarToken(tokenFirmaAlterada)) {
            throw new AssertionError("El token con firma alterada debió rechazarse.");
        }
        System.out.println("[OK] Token con 1 letra alterada en Firma -> RECHAZADO.");

        // 4) Token expirado
        String tokenCorto = TokenUtil.generarToken(1, "operador1", "OPERADOR", 10L);
        Thread.sleep(30L);
        if (TokenUtil.validarToken(tokenCorto)) {
            throw new AssertionError("El token expirado debió rechazarse.");
        }
        System.out.println("[OK] Token expirado -> RECHAZADO.");

        System.out.println("=== [EXITO] TokenUtil pasó todas las pruebas ===");
    }
}
