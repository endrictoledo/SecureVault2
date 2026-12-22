/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.modelo;

import java.util.List;

/**
 * Resultado estructurado de AUDITAR_BITACORA enviado al Cliente JavaFX del Auditor.
 * Permite mostrar el banner verde (cadena íntegra) o la alerta roja de Tampering
 * resaltando exactamente los IDs comprometidos en la tabla.
 */

/**
 *
 * @author endri
 */
public class ResultadoAuditoria {

    private boolean cadenaIntegra;
    private int totalRegistros;
    private Long idPrimerRegistroAlterado;
    private String hashEsperado;
    private String hashEncontrado;
    private String mensajeDetalle;
    private List<Long> idsComprometidos;

    public ResultadoAuditoria() {
    }

    public ResultadoAuditoria(
            boolean cadenaIntegra,
            int totalRegistros,
            Long idPrimerRegistroAlterado,
            String hashEsperado,
            String hashEncontrado,
            String mensajeDetalle,
            List<Long> idsComprometidos) {
        this.cadenaIntegra = cadenaIntegra;
        this.totalRegistros = totalRegistros;
        this.idPrimerRegistroAlterado = idPrimerRegistroAlterado;
        this.hashEsperado = hashEsperado;
        this.hashEncontrado = hashEncontrado;
        this.mensajeDetalle = mensajeDetalle;
        this.idsComprometidos = idsComprometidos;
    }

    public boolean isCadenaIntegra() {
        return cadenaIntegra;
    }

    public int getTotalRegistros() {
        return totalRegistros;
    }

    public Long getIdPrimerRegistroAlterado() {
        return idPrimerRegistroAlterado;
    }

    public String getHashEsperado() {
        return hashEsperado;
    }

    public String getHashEncontrado() {
        return hashEncontrado;
    }

    public String getMensajeDetalle() {
        return mensajeDetalle;
    }

    public List<Long> getIdsComprometidos() {
        return idsComprometidos;
    }
}