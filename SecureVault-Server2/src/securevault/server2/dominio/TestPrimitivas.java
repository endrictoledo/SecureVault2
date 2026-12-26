/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dominio;

/**
 *
 * @author endri
 */
public final class TestPrimitivas {

    public static void main(String[] args) {
        System.out.println("=== Pruebas de Primitivas de Dominio Inmutables ===");

        // 1) Datos válidos -> DEBEN pasar
        NombreUsuario u = NombreUsuario.of("operador1");
        MontoOrden m = MontoOrden.of("15000");
        NombreBeneficiario b = NombreBeneficiario.of("Proveedor México S.A.");
        DescripcionOrden d = DescripcionOrden.of("Pago factura 102 por servicios de red");
        System.out.println("[OK] Datos válidos aceptados: " + u + " | $" + m.textoCanonico() + " | " + b);

        // 2) Ataques / datos inválidos -> TODOS deben lanzar ValidacionDominioException
        probarRechazo("SQL Injection en usuario", () -> NombreUsuario.of("admin' OR '1'='1"));
        probarRechazo("Monto negativo", () -> MontoOrden.of("-50.00"));
        probarRechazo("Monto con 3 decimales", () -> MontoOrden.of("100.999"));
        probarRechazo("Beneficiario con script", () -> NombreBeneficiario.of("<script>alert(1)</script>"));
        probarRechazo("Descripción con salto de línea (Log Injection)", () -> DescripcionOrden.of("Factura\nFalsa"));
        probarRechazo("Descripción con delimitador '|'", () -> DescripcionOrden.of("Pago|REF-INYECTADA"));
        probarRechazo("PIN MFA en char[] no numérico", () -> PinMfa.validarComoChars("12ab56".toCharArray()));

        System.out.println("=== [EXITO] Todas las Primitivas de Dominio funcionan correctamente ===");
    }

    private static void probarRechazo(String nombrePrueba, Runnable accion) {
        try {
            accion.run();
            throw new AssertionError("[FALLO] Debió rechazarse: " + nombrePrueba);
        } catch (ValidacionDominioException esperado) {
            System.out.println("[OK] Rechazado (" + nombrePrueba + "): " + esperado.getMessage());
        }
    }
}