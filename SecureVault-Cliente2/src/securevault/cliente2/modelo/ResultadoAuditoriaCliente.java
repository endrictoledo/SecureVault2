package securevault.cliente2.modelo;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Resultado de AUDITAR_BITACORA recibido por el Cliente JavaFX del Auditor.
 */
public final class ResultadoAuditoriaCliente {

    private final boolean cadenaIntegra;
    private final int totalRegistros;
    private final Long idPrimerRegistroAlterado;
    private final String hashEsperado;
    private final String hashEncontrado;
    private final String mensajeDetalle;
    private final Set<Long> idsComprometidos;

    public ResultadoAuditoriaCliente(
            boolean cadenaIntegra,
            int totalRegistros,
            Long idPrimerRegistroAlterado,
            String hashEsperado,
            String hashEncontrado,
            String mensajeDetalle,
            Set<Long> idsComprometidos) {
        this.cadenaIntegra = cadenaIntegra;
        this.totalRegistros = totalRegistros;
        this.idPrimerRegistroAlterado = idPrimerRegistroAlterado;
        this.hashEsperado = hashEsperado;
        this.hashEncontrado = hashEncontrado;
        this.mensajeDetalle = mensajeDetalle;
        this.idsComprometidos = idsComprometidos != null
                ? Collections.unmodifiableSet(new HashSet<>(idsComprometidos))
                : Collections.<Long>emptySet();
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

    public Set<Long> getIdsComprometidos() {
        return idsComprometidos;
    }
}
