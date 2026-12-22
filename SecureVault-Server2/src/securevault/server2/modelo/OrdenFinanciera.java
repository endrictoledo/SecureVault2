/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.modelo;

/**
 *
 * @author endri
 */
/**
 * Modelo de una orden financiera con sus datos ya descifrados para lógica de
 * negocio y JSON. IMPORTANTE: En MySQL (tabla 'ordenes') los 4 campos sensibles
 * (monto, beneficiario, descripcion, documentoRespaldo) SIEMPRE se guardan
 * CIFRADOS con SV_AES_STORAGE_KEY.
 */
public class OrdenFinanciera {

    private long idOrden;
    private String monto;
    private String beneficiario;
    private String descripcion;
    private String documentoRespaldo;
    private int idSolicitante;
    private String usernameSolicitante;
    private String firmaSolicitante;
    private String estado; // PENDIENTE, AUTORIZADA o RECHAZADA
    private Integer idAutorizador; // Puede ser null mientras esté PENDIENTE
    private String firmaAutorizador;
    private String fechaCreacion;
    private String fechaResolucion;
    private boolean firmaSolicitanteValida;

    public OrdenFinanciera() {
    }

    public OrdenFinanciera(long idOrden, String monto, String beneficiario,
            String descripcion, String documentoRespaldo, int idSolicitante,
            String usernameSolicitante, String firmaSolicitante, String estado,
            Integer idAutorizador, String firmaAutorizador, String fechaCreacion,
            String fechaResolucion) {
        this.idOrden = idOrden;
        this.monto = monto;
        this.beneficiario = beneficiario;
        this.descripcion = descripcion;
        this.documentoRespaldo = documentoRespaldo;
        this.idSolicitante = idSolicitante;
        this.usernameSolicitante = usernameSolicitante;
        this.firmaSolicitante = firmaSolicitante;
        this.estado = estado;
        this.idAutorizador = idAutorizador;
        this.firmaAutorizador = firmaAutorizador;
        this.fechaCreacion = fechaCreacion;
        this.fechaResolucion = fechaResolucion;
    }

    public long getIdOrden() {
        return idOrden;
    }

    public String getMonto() {
        return monto;
    }

    public String getBeneficiario() {
        return beneficiario;
    }

    public String getDescripcion() {
        return descripcion;
    }

    public String getDocumentoRespaldo() {
        return documentoRespaldo;
    }

    public int getIdSolicitante() {
        return idSolicitante;
    }

    public String getUsernameSolicitante() {
        return usernameSolicitante;
    }

    public String getFirmaSolicitante() {
        return firmaSolicitante;
    }

    public String getEstado() {
        return estado;
    }

    public Integer getIdAutorizador() {
        return idAutorizador;
    }

    public String getFirmaAutorizador() {
        return firmaAutorizador;
    }

    public String getFechaCreacion() {
        return fechaCreacion;
    }

    public String getFechaResolucion() {
        return fechaResolucion;
    }

    public boolean isFirmaSolicitanteValida() {
        return firmaSolicitanteValida;
    }

    public void setFirmaSolicitanteValida(boolean firmaSolicitanteValida) {
        this.firmaSolicitanteValida = firmaSolicitanteValida;
    }

    public String obtenerCadenaCanonicaCreacion() {
        return monto + "|" + beneficiario + "|" + descripcion + "|" + documentoRespaldo;
    }
}
